// @vitest-environment node
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { resolveCodeflyGatewayContext } from "@/lib/codefly-gateway-context";
import { gatewayBase } from "@/lib/gateway-endpoint";
import { POST } from "../route";

vi.mock("@/lib/codefly-gateway-context", () => ({
	resolveCodeflyGatewayContext: vi.fn(),
}));
vi.mock("@/lib/gateway-endpoint", () => ({ gatewayBase: vi.fn() }));

const origin = "https://example.test";
const base = "https://gateway.example.test/rest";
const headers = {
	origin,
	"sec-fetch-site": "same-origin",
	authorization: "Bearer viewer-secret",
	"content-type": "application/json",
};
const installationId = "inst-1";
const inspect = { kind: "inspect", installationId };
const version = { installationId, revision: 1, digest: "signed" };
const app = "example";
const grant = { kind: "grant", ...version, app, role: "user", team: "team-1" };
const run = {
	kind: "run",
	...version,
	app,
	operation: "item.read",
	ticket: "once",
};
const access = {
	installationRevision: 8,
	...version,
	target: "suite",
	protected: true,
	manager: false,
	apps: [],
	grants: [],
};
const gateway = vi.fn<typeof fetch>();

function request(
	body: unknown,
	overrides: Record<string, string> = {},
	query = "",
) {
	return new Request(`${origin}/api/solution-apps${query}`, {
		method: "POST",
		headers: { ...headers, ...overrides },
		body: typeof body === "string" ? body : JSON.stringify(body),
	});
}

beforeEach(() => {
	vi.mocked(gatewayBase).mockReturnValue(base);
	vi.mocked(resolveCodeflyGatewayContext).mockReturnValue({
		publicOrigin: origin,
		internalToken: "internal-secret",
	});
	vi.stubGlobal("fetch", gateway);
});

afterEach(() => {
	vi.unstubAllGlobals();
	gateway.mockReset();
});

it("pins the gateway path, origin and credentials, forwarding no caller context or cookies", async () => {
	gateway.mockResolvedValue(
		Response.json(access, {
			headers: { "set-cookie": "secret", "x-codefly-app-actor": "private" },
		}),
	);
	const incoming = request(inspect, {
		cookie: "session=secret",
		"x-codefly-internal-token": "fake",
		"x-codefly-page": "other",
		"x-codefly-app-actor": "forged",
		"x-work-context": "forged",
		"x-user-id": "forged",
	});
	const result = await POST(incoming);
	expect(result.status).toBe(200);
	expect(await result.json()).toEqual(access);
	expect(result.headers.get("cache-control")).toBe("no-store");
	expect(result.headers.get("set-cookie")).toBeNull();
	expect(result.headers.get("x-codefly-app-actor")).toBeNull();
	expect(gateway).toHaveBeenCalledExactlyOnceWith(`${base}/_solution-apps`, {
		method: "POST",
		signal: incoming.signal,
		redirect: "error",
		cache: "no-store",
		headers: {
			"x-codefly-internal-token": "internal-secret",
			"X-Codefly-Public-Origin": origin,
			authorization: headers.authorization,
			"content-type": "application/json",
		},
		body: JSON.stringify(inspect),
	});
});

it("rejects ambiguous origins, cookie-only requests and unavailable trust before forwarding", async () => {
	for (const origin of [
		"",
		"null",
		"https://other.test",
		"https://example.test/path",
	]) {
		const req = request(inspect, { origin, "x-forwarded-host": "other.test" });
		if (!origin) req.headers.delete("origin");
		expect((await POST(req)).status).toBe(403);
	}
	for (const site of ["none", "cross-site", "same-site"])
		expect(
			(await POST(request(inspect, { "sec-fetch-site": site }))).status,
		).toBe(403);
	for (const authorization of [
		"",
		"Basic abc",
		"Bearer cfly_sk_fake",
		"Bearer x, Bearer y",
	])
		expect(
			(await POST(request(inspect, { authorization, cookie: "session=fake" })))
				.status,
		).toBe(401);
	vi.mocked(gatewayBase).mockReturnValue(null);
	expect((await POST(request(inspect))).status).toBe(503);
	vi.mocked(resolveCodeflyGatewayContext).mockReturnValue(undefined);
	expect((await POST(request(inspect))).status).toBe(503);
	expect(gateway).not.toHaveBeenCalled();
});

it("admits only the exact per-kind selection and safe revisions", async () => {
	for (const body of [
		"",
		"null",
		[],
		{ ...inspect, installationId: 2 },
		{ ...inspect, app },
		{ ...inspect, kind: "check-legacy" },
		{ ...inspect, installation_id: "other" },
		{ ...inspect, kind: "activate", digest: "reviewed", revision: 0 },
		{ ...grant, role: "owner" },
		{ ...grant, team: "" },
		{ ...grant, kind: "revoke", digest: undefined },
		{ ...run, ticket: undefined },
		{ ...run, input: {} },
		{ ...run, app: "../other" },
		{ ...run, revision: 0 },
		{ ...run, revision: -1 },
		{ ...run, revision: 1.2 },
		{ ...run, revision: Number.MAX_SAFE_INTEGER + 1 },
		{ ...run, revision: "1" },
		{ ...run, kind: "open" },
		{ ...run, ticket: "x".repeat(16384) },
		'{"kind":"run","kind":"inspect","installationId":"inst-1"}',
	])
		expect((await POST(request(body))).status, JSON.stringify(body)).toBe(400);
	expect(
		(await POST(request(inspect, { "content-type": "text/plain" }))).status,
	).toBe(400);
	expect((await POST(request(inspect, {}, "?app=other"))).status).toBe(400);
	expect(gateway).not.toHaveBeenCalled();
});

it("passes activation revision zero, versioned mutations and a raw object result", async () => {
	for (const body of [
		{
			kind: "activate",
			installationRevision: 8,
			installationId,
			digest: "reviewed",
			revision: 0,
		},
		grant,
		{ ...grant, kind: "revoke" },
		{ kind: "suspend", ...version, app },
		{ kind: "resume", ...version, app },
		run,
	]) {
		const answer =
			body.kind === "run" ? { items: [{ id: "example" }] } : access;
		gateway.mockResolvedValueOnce(Response.json(answer));
		const result = await POST(request(body));
		expect(await result.json()).toEqual(answer);
		expect(JSON.parse(String(gateway.mock.lastCall?.[1]?.body))).toEqual(body);
	}
});

it("refuses foreign tickets, diagnostics, credentials, URLs and malformed upstream successes", async () => {
	const action = { operation: "item.read", label: "Read", ticket: "fresh" };
	const opened = {
		...access,
		apps: [
			{
				name: app,
				title: "Example",
				user: true,
				admin: false,
				suspended: false,
				actions: [action],
			},
		],
	};
	gateway.mockResolvedValueOnce(Response.json(opened));
	expect(
		await (await POST(request({ ...inspect, kind: "open", app }))).json(),
	).toEqual(opened);
	for (const [body, answer] of [
		[inspect, opened],
		[inspect, { ...access, installationId: "another" }],
		[inspect, { ...access, availableDigest: "other" }],
		[inspect, { ...access, extra: true }],
		[run, []],
		[run, { call: {} }],
		[run, { nested: [{ token: "private" }] }],
		[run, { text: "https://internal.example" }],
		[run, { text: "viewer-secret" }],
		[run, { text: "internal-secret" }],
	]) {
		gateway.mockResolvedValueOnce(Response.json(answer));
		expect((await POST(request(body))).status).toBe(503);
	}
	for (const status of [400, 401, 403, 404, 409, 500, 503]) {
		gateway.mockResolvedValueOnce(
			Response.json({ error: "secret" }, { status }),
		);
		const result = await POST(request(inspect));
		expect(result.status).toBe(status === 500 || status === 404 ? 503 : status);
		expect(await result.text()).not.toContain("secret");
	}
	gateway.mockResolvedValueOnce(new Response("missing route", { status: 404 }));
	expect((await POST(request(inspect))).status).toBe(503);
	gateway.mockResolvedValueOnce(
		Response.json(
			{ error: "ordinary" },
			{ status: 404, headers: { "X-Codefly-App-Access": "ordinary/v1" } },
		),
	);
	const ordinary = await POST(request(inspect));
	expect(ordinary.status).toBe(404);
	expect(ordinary.headers.get("X-Codefly-App-Access")).toBe("ordinary/v1");
	gateway.mockRejectedValueOnce(new Error("private failure"));
	expect((await POST(request(inspect))).status).toBe(503);
});
