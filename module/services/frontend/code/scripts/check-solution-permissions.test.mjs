// @vitest-environment node
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { POST } from "../src/app/api/solution-apps/route";
import {
	browserPost,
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
					personId: actor === "allowed" ? "one" : "two",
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
								id: row.installationId,
								organizationId: "org",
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
					authorization: `Bearer ${actor}`,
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
