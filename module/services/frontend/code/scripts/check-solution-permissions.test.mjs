// @vitest-environment node
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { POST } from "../src/app/api/solution-apps/route";
import {
	browserPost,
	checkIsolation,
	checkPermissions,
} from "./check-solution-permissions.mjs";

vi.mock("@/lib/codefly-gateway-context", () => ({
	resolveCodeflyGatewayContext: () => ({
		publicOrigin: "https://example.test",
		internalToken: "internal-secret",
	}),
}));
vi.mock("@/lib/gateway-endpoint", () => ({
	gatewayBase: () => "https://gateway.example.test",
}));

const row = {
	target: "desk",
	installationId: "installation",
	digest: "signed",
	app: "browse",
	operation: "items.list",
	expected: { items: [] },
};
const plan = {
	targets: [row.target],
	organizationId: "org",
	allowedPersonId: "one",
	deniedPersonId: "two",
	checks: [row],
};
const access = {
	installationId: row.installationId,
	target: row.target,
	protected: true,
	revision: 1,
	installationRevision: 2,
	digest: row.digest,
	manager: false,
	grants: [],
	apps: [
		{
			name: row.app,
			title: "Browse",
			user: true,
			admin: false,
			suspended: false,
			actions: [
				{ operation: row.operation, label: "List", ticket: "single-use" },
			],
		},
	],
};
const gateway = vi.fn();
beforeEach(() => vi.stubGlobal("fetch", gateway));
afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
	gateway.mockReset();
});

// Exercise the real public route. The gateway responses are controlled here.
function transport(overrides = {}) {
	return async (actor, path, body) => {
		if (path.endsWith("/Current"))
			return {
				status: 200,
				body: {
					personId:
						actor === "allowed"
							? (overrides.reader ?? "one")
							: (overrides.member ?? "two"),
					organizationId: "org",
					...overrides.session,
				},
			};
		if (path.endsWith("/ListHeld"))
			return {
				status: 200,
				body: {
					installations: [
						{
							installation: {
								id: overrides.id ?? row.installationId,
								organizationId: overrides.org ?? "org",
								target: "desk",
								status: "STATUS_ACTIVE",
							},
							roles:
								actor === "denied" ? (overrides.roles ?? ["user"]) : ["user"],
						},
					],
				},
			};
		expect(path).toBe("/api/solution-apps");
		const response = await POST(
			new Request(`https://example.test${path}`, {
				method: "POST",
				headers: {
					origin: "https://example.test",
					"content-type": "application/json",
					authorization: `Bearer ${overrides.prefix ?? ""}${actor}`,
				},
				body: JSON.stringify(body),
			}),
		);
		return { status: response.status, body: await response.json() };
	};
}
function answers({
	opened = access,
	denial = 403,
	result = row.expected,
	replay = 403,
} = {}) {
	for (const [status, body] of [
		[200, opened],
		[denial, opened],
		[200, result],
		[replay, result],
	]) {
		gateway.mockResolvedValueOnce(Response.json(body, { status }));
	}
}

it("checks a real ticketed selection, another installation member and identical replay", async () => {
	answers();
	await expect(checkPermissions(plan, transport())).resolves.toBe(1);
	const open = {
		kind: "open",
		installationId: row.installationId,
		app: row.app,
	};
	const run = {
		...open,
		kind: "run",
		revision: 1,
		digest: row.digest,
		operation: row.operation,
		ticket: "single-use",
	};
	expect(
		gateway.mock.calls.map(([, init]) => [
			init.headers.authorization,
			JSON.parse(init.body),
		]),
	).toEqual([
		["Bearer allowed", open],
		["Bearer denied", open],
		["Bearer allowed", run],
		["Bearer allowed", run],
	]);
});
it.each([200, 401, 404, 409, 503])(
	"never counts HTTP %i as a policy denial",
	async (denial) => {
		answers({ denial });
		await expect(checkPermissions(plan, transport())).rejects.toThrow(
			"ungranted member",
		);
		expect(gateway).toHaveBeenCalledTimes(2);
	},
);
it.each([
	{ replay: 200 },
	{ replay: 503 },
	{ result: { items: [], extra: "unreviewed" } },
	{ opened: { ...access, digest: "old" } },
	{ opened: { ...access, manager: true } },
	{ opened: { ...access, apps: [{ ...access.apps[0], admin: true }] } },
	{ opened: { ...access, apps: [{ ...access.apps[0], actions: [] }] } },
])("fails on replay, changed results or wrong delivery %#", async (opts) => {
	answers(opts);
	await expect(checkPermissions(plan, transport())).rejects.toThrow(/check 1/);
});
it.each([
	{ session: { castTeamId: "team" } },
	{ session: { roleView: [{}] } },
	{ session: { organizationId: "other" } },
	{ roles: [] },
	{ roles: ["admin", "user"] },
])("requires two real installation members %#", async (override) => {
	await expect(checkPermissions(plan, transport(override))).rejects.toThrow();
	expect(gateway).not.toHaveBeenCalled();
});
it("requires a nonempty plan and checks every row", async () => {
	await expect(
		checkPermissions({ ...plan, checks: [] }, transport()),
	).rejects.toThrow();
	answers();
	answers({ denial: 200 });
	await expect(
		checkPermissions({ ...plan, checks: [row, row] }, transport()),
	).rejects.toThrow("check 2");
});
it("requires a known result and distinct people before contacting the host", async () => {
	const post = vi.fn();
	await expect(
		checkPermissions({ ...plan, checks: [{ ...row, expected: {} }] }, post),
	).rejects.toThrow("invalid permission plan");
	await expect(
		checkPermissions({ ...plan, deniedPersonId: "one" }, post),
	).rejects.toThrow("different people");
	expect(post).not.toHaveBeenCalled();
});
it("cannot silently omit a solution selected for delivery", async () => {
	await expect(
		checkPermissions({ ...plan, targets: ["desk", "notes"] }, transport()),
	).rejects.toThrow("inventory");
	expect(gateway).not.toHaveBeenCalled();
});
const extraAction = {
	operation: "history.list",
	label: "History",
	ticket: "single-use-history",
};
function withAction(action) {
	const [app] = access.apps;
	return {
		...access,
		apps: [{ ...app, actions: [...app.actions, action] }],
	};
}

it("refuses an unplanned ticketed read before running any action", async () => {
	answers({ opened: withAction(extraAction) });
	await expect(checkPermissions(plan, transport())).rejects.toThrow(
		"ticketed operations",
	);
	expect(gateway).toHaveBeenCalledTimes(1);
});
it("requires all reads in this app even when another app checks the same operation", async () => {
	answers({ opened: withAction(extraAction) });
	const sibling = { ...row, app: "reports", operation: extraAction.operation };
	await expect(
		checkPermissions({ ...plan, checks: [row, sibling] }, transport()),
	).rejects.toThrow("ticketed operations");
	expect(gateway).toHaveBeenCalledTimes(1);
});
it("stops if a planned read is missing its ticket on the first open", async () => {
	answers();
	const history = { ...row, operation: extraAction.operation };
	await expect(
		checkPermissions({ ...plan, checks: [row, history] }, transport()),
	).rejects.toThrow("ticketed operations");
	expect(gateway).toHaveBeenCalledTimes(1);
});
it("rejects duplicate ticketed operations", async () => {
	answers({ opened: withAction({ ...extraAction, operation: row.operation }) });
	await expect(checkPermissions(plan, transport())).rejects.toThrow(
		"ticketed operations",
	);
	expect(gateway).toHaveBeenCalledTimes(1);
});
it("checks both ticketed reads and permits unbound labels", async () => {
	const history = { ...row, operation: extraAction.operation };
	const opened = withAction(extraAction);
	opened.apps[0].actions.push({ label: "Later", operation: "items.edit" });
	answers({ opened });
	answers({ opened });
	await expect(
		checkPermissions({ ...plan, checks: [history, row] }, transport()),
	).resolves.toBe(2);
	expect(gateway).toHaveBeenCalledTimes(8);
});
it("checks ticket coverage independently in the second organization", async () => {
	bothAnswers({
		opened: { ...withAction(extraAction), installationId: "second" },
	});
	await expect(
		checkIsolation(plan, secondPlan, transport(), secondTransport()),
	).rejects.toThrow("ticketed operations");
	expect(gateway).toHaveBeenCalledTimes(5);
});

it("cannot accept a generic 403 as evidence of a grant refusal", async () => {
	answers();
	const request = transport();
	await expect(
		checkPermissions(plan, (actor, path, body) =>
			actor === "denied" && body.kind === "open"
				? { status: 403, body: { error: "Forbidden" } }
				: request(actor, path, body),
		),
	).rejects.toThrow("ungranted member");
});
it.each([
	"http://example.test",
	"https://actor@example.test",
	"https://example.test/page",
])("refuses untrusted origin input %s", async (origin) => {
	await expect(browserPost({}, origin, {})).rejects.toThrow("origin");
});

it("sends same-origin browser probes without cookies and requires uncached denials", async () => {
	const browser = {
		newPage: async () => ({
			route: async () => {},
			goto: async () => {},
			evaluate: (run, input) => run(input),
		}),
	};
	const post = await browserPost(browser, "https://example.test", {
		allowed: "reader",
		denied: "member",
	});
	const path = "/api/solution-apps";
	const body = { kind: "inspect", installationId: row.installationId };
	const denial = { error: "App access denied." };
	gateway
		.mockResolvedValueOnce(
			Response.json(denial, {
				status: 403,
				headers: { "cache-control": "no-store" },
			}),
		)
		.mockResolvedValueOnce(Response.json(denial, { status: 403 }));

	await expect(post("denied", path, body)).resolves.toEqual({
		status: 403,
		body: denial,
	});
	await expect(post("allowed", path, body)).rejects.toThrow(
		"unexpected response headers",
	);
	for (const [index, token] of ["member", "reader"].entries()) {
		expect(gateway).toHaveBeenNthCalledWith(
			index + 1,
			path,
			expect.objectContaining({
				method: "POST",
				mode: "same-origin",
				redirect: "error",
				credentials: "omit",
				cache: "no-store",
				headers: {
					"content-type": "application/json",
					authorization: `Bearer ${token}`,
				},
				body: JSON.stringify(body),
			}),
		);
	}
});

const secondRow = {
	...row,
	installationId: "second",
	expected: { items: [{ id: "only-second" }] },
};
const secondPlan = {
	...plan,
	organizationId: "org-b",
	allowedPersonId: "three",
	deniedPersonId: "four",
	checks: [secondRow],
};
function secondTransport() {
	return transport({
		prefix: "other-",
		reader: "three",
		member: "four",
		session: { organizationId: "org-b" },
		id: "second",
		org: "org-b",
	});
}

function bothAnswers(override = {}) {
	answers();
	answers({
		opened: { ...access, installationId: "second" },
		result: secondRow.expected,
		...override,
	});
}

it("proves both reads and requires reciprocal cross-organization refusals", async () => {
	bothAnswers();
	for (let i = 0; i < 4; i++)
		gateway.mockResolvedValueOnce(Response.json({}, { status: 403 }));
	await expect(
		checkIsolation(plan, secondPlan, transport(), secondTransport()),
	).resolves.toBe(1);
	for (const [, init] of gateway.mock.calls.slice(8)) {
		const foreignId = JSON.parse(init.body).installationId;
		expect(init.headers.authorization).toBe(
			foreignId === row.installationId
				? "Bearer other-allowed"
				: "Bearer allowed",
		);
	}
	const cross = gateway.mock.calls
		.slice(8)
		.map(([, init]) => JSON.parse(init.body));
	for (const installationId of ["installation", "second"]) {
		expect(cross).toContainEqual({ kind: "inspect", installationId });
		expect(cross).toContainEqual({
			kind: "open",
			installationId,
			app: "browse",
		});
	}
});
it.each([200, 401, 404, 503])(
	"fails on unexpected cross-organization status %i",
	async (status) => {
		bothAnswers();
		gateway.mockResolvedValueOnce(Response.json({}, { status }));
		await expect(
			checkIsolation(plan, secondPlan, transport(), secondTransport()),
		).rejects.toThrow("foreign");
	},
);
it("fails when one organization receives the other's data", async () => {
	bothAnswers({ result: row.expected });
	await expect(
		checkIsolation(plan, secondPlan, transport(), secondTransport()),
	).rejects.toThrow("fixture result mismatch");
});
it.each([
	{ organizationId: "org" },
	{ deniedPersonId: "one" },
	{ checks: [{ ...secondRow, installationId: row.installationId }] },
	{ checks: [{ ...secondRow, operation: "other.list" }] },
	{ checks: [{ ...secondRow, digest: "other" }] },
	{ checks: [{ ...secondRow, expected: row.expected }] },
	{ checks: [secondRow, secondRow] },
])(
	"rejects ambiguous tenant controls before using sessions %#",
	async (override) => {
		const post = vi.fn();
		await expect(
			checkIsolation(plan, { ...secondPlan, ...override }, post, post),
		).rejects.toThrow();
		expect(post).not.toHaveBeenCalled();
	},
);

const timedRow = { ...row, verifyReadTime: true };
const timedPlan = { ...plan, checks: [timedRow] };
const start = 1700000000123;

function timedTransport() {
	const post = transport();
	return async (actor, path, body) => {
		const reply = await post(actor, path, body);
		if (body.kind === "run") vi.setSystemTime(start + 10);
		return reply;
	};
}

it("checks a live read timestamp inside the request while preserving the exact fixture", async () => {
	vi.setSystemTime(start);
	answers({ result: { ...row.expected, readUnixMillis: String(start + 5) } });
	await expect(checkPermissions(timedPlan, timedTransport())).resolves.toBe(1);
});

it.each([
	{},
	{ readUnixMillis: start },
	{ readUnixMillis: `0${start}` },
	{ readUnixMillis: String(start - 1) },
	{ readUnixMillis: String(start + 11) },
	{ readUnixMillis: String(start), items: [{ id: "other" }] },
	{ readUnixMillis: String(start), extra: "unchecked" },
])("refuses an invalid read time or a changed fixture %#", async (override) => {
	vi.setSystemTime(start);
	answers({ result: { ...row.expected, ...override } });
	await expect(checkPermissions(timedPlan, timedTransport())).rejects.toThrow(
		"fixture result mismatch",
	);
});

it("keeps the exact result comparison by default", async () => {
	answers({ result: { ...row.expected, readUnixMillis: String(Date.now()) } });
	await expect(checkPermissions(plan, transport())).rejects.toThrow(
		"fixture result mismatch",
	);
});

it("rejects conflicting read time expectations before session use", async () => {
	const post = vi.fn();
	const expected = { ...row.expected, readUnixMillis: String(start) };
	await expect(
		checkPermissions({ ...plan, checks: [{ ...timedRow, expected }] }, post),
	).rejects.toThrow("invalid permission plan");
	expect(post).not.toHaveBeenCalled();
});

it("requires both organizations to check the same time field", async () => {
	const post = vi.fn();
	await expect(
		checkIsolation(timedPlan, secondPlan, post, post),
	).rejects.toThrow("matching operations");
	expect(post).not.toHaveBeenCalled();
});

it("does not count two different read times as proof of tenant isolation", async () => {
	const post = vi.fn();
	const stamped = (item, time) => ({
		...item,
		expected: { ...row.expected, readUnixMillis: String(time) },
	});
	await expect(
		checkIsolation(
			{ ...plan, checks: [stamped(row, start)] },
			{ ...secondPlan, checks: [stamped(secondRow, start + 10)] },
			post,
			post,
		),
	).rejects.toThrow("matching operations");
	expect(post).not.toHaveBeenCalled();
});

it("checks timed reads and cross-organization denials together", async () => {
	vi.setSystemTime(start);
	answers({ result: { ...row.expected, readUnixMillis: String(start) } });
	answers({
		opened: { ...access, installationId: "second" },
		result: { ...secondRow.expected, readUnixMillis: String(start) },
	});
	for (let i = 0; i < 4; i++)
		gateway.mockResolvedValueOnce(Response.json({}, { status: 403 }));
	await expect(
		checkIsolation(
			timedPlan,
			{ ...secondPlan, checks: [{ ...secondRow, verifyReadTime: true }] },
			transport(),
			secondTransport(),
		),
	).resolves.toBe(1);
});
