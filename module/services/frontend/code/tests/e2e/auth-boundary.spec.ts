import { expect, type Page, test } from "@playwright/test";
import { productOrigin } from "../../src/test/codefly-endpoints";
import { signInForScenario } from "./fixture-session";

// Exercise the public Connect routes without relying on UI visibility.
// The frontend forwards requests to its declared gateway. A direct Accounts
// address is outside the frontend graph and can resolve to a different run.
const FRONTEND = process.env.PLAYWRIGHT_BASE_URL ?? productOrigin();

async function loginAs(page: Page, fixtureName: string): Promise<string> {
	await signInForScenario(page, fixtureName);
	await expect(page.getByRole("heading", { name: /^Welcome back/ })).toBeVisible({ timeout: 20000 });
	await expect
		.poll(async () =>
			(await page.context().cookies()).some(
				(item) => item.name === "codefly_rt" && item.value.length > 0,
			),
		)
		.toBe(true);

	const refresh = await page.evaluate(async () => {
		const response = await fetch("/v1/auth/refresh", {
			method: "POST",
			credentials: "include",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({}),
		});
		return {
			status: response.status,
			body: await response.text(),
		};
	});
	if (refresh.status < 200 || refresh.status >= 300) {
		throw new Error(`refresh failed with HTTP ${refresh.status}`);
	}
	const data = JSON.parse(refresh.body) as { accessToken: string };
	return data.accessToken;
}

async function rpc(
	service: string,
	method: string,
	body: Record<string, unknown>,
	bearer?: string,
): Promise<{ status: number; body: string }> {
	const headers: Record<string, string> = {
		"Content-Type": "application/json",
		"Connect-Protocol-Version": "1",
	};
	if (bearer) headers["Authorization"] = `Bearer ${bearer}`;
	const res = await fetch(`${FRONTEND}/${service}/${method}`, {
		method: "POST",
		headers,
		body: JSON.stringify(body),
	});
	return { status: res.status, body: await res.text() };
}

function accessClaims(token: string): { sub: string; org: string } {
	const [, payload] = token.split(".");
	if (!payload) throw new Error("access token has no payload");
	return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
		sub: string;
		org: string;
	};
}

test.describe("Server-side auth boundary", () => {
	test("ListUsers requires authentication (no bearer → 401)", async () => {
		// The gateway rejects a missing bearer before Accounts runs.
		const r = await rpc("saas.accounts.v1.UserService", "ListUsers", {});
		expect(r.status).toBe(401);
		expect(r.body.trim()).toBe("authentication required");
	});

	test("ListUsers rejects a member's bearer (Bob → permission_denied)", async ({
		page,
	}) => {
		const bobToken = await loginAs(page, "Bob Williams");
		const r = await rpc(
			"saas.accounts.v1.UserService",
			"ListUsers",
			{},
			bobToken,
		);
		// Bob authenticates fine but lacks platform_admin → server returns
		// PermissionDenied, mapped to HTTP 403 by Connect.
		expect(r.status).toBe(403);
		expect(r.body.toLowerCase()).toMatch(/denied|forbidden|permission|admin/);
	});

	test("ListUsers accepts a super_admin's bearer (Sarah → 200)", async ({
		page,
	}) => {
		const sarahToken = await loginAs(page, "Sarah Chen");
		const r = await rpc(
			"saas.accounts.v1.UserService",
			"ListUsers",
			{ pageSize: 10 },
			sarahToken,
		);
		expect(r.status).toBe(200);
		// Body is JSON-encoded ListUsersResponse; just confirm the shape.
		const json = JSON.parse(r.body) as { users?: unknown[] };
		expect(Array.isArray(json.users)).toBe(true);
	});

	test("member cannot substitute tenant/resource IDs into admin mutations", async ({
		page,
	}) => {
		const bobToken = await loginAs(page, "Bob Williams");
		const claims = accessClaims(bobToken);

		const teams = await rpc(
			"saas.accounts.v1.TeamService",
			"ListTeams",
			{ orgId: claims.org },
			bobToken,
		);
		expect(teams.status).toBe(200);
		const teamID = (JSON.parse(teams.body) as { teams?: Array<{ id: string }> })
			.teams?.[0]?.id;
		expect(teamID).toBeTruthy();

		const probes = [
			await rpc(
				"saas.accounts.v1.OrganizationService",
				"AddMember",
				{
					orgId: claims.org,
					userId: "00000000-0000-4000-8000-000000000001",
					role: "ORG_ROLE_MEMBER",
				},
				bobToken,
			),
			await rpc(
				"saas.accounts.v1.TeamService",
				"RemoveMember",
				{
					teamId: teamID,
					userId: claims.sub,
				},
				bobToken,
			),
			await rpc(
				"saas.accounts.v1.APIKeyService",
				"CreateAPIKey",
				{
					organizationId: claims.org,
					name: "unauthorized-key",
					environment: "API_KEY_ENVIRONMENT_TEST",
				},
				bobToken,
			),
			await rpc(
				"saas.accounts.v1.WebhookService",
				"CreateSubscription",
				{
					orgId: claims.org,
					url: "https://example.com/hooks/codefly",
					events: ["saas.user.created"],
				},
				bobToken,
			),
		];

		for (const probe of probes) {
			expect(probe.status).toBe(403);
			expect(probe.body.toLowerCase()).toMatch(/admin|owner|permission|denied/);
		}

		// Tenant members may read the roster, proving the read/mutation split.
		const roster = await rpc(
			"saas.accounts.v1.TeamService",
			"ListMembers",
			{ teamId: teamID },
			bobToken,
		);
		expect(roster.status).toBe(200);
	});

	test("BeginOAuth is in the public allowlist (no bearer → 200)", async () => {
		// The whole point of BeginOAuth is to be the entry point of a
		// login flow — it MUST be reachable without auth. Confirms the
		// public-procedure allowlist correctly includes it.
		const r = await rpc("saas.accounts.v1.AuthService", "BeginOAuth", {
			provider: "workos",
			redirectUri: `${FRONTEND}/auth/callback`,
		});
		// 200 = signer + redirect policy wired; 400 = the local placeholder
		// redirect allowlist rejected the URI; 412 = signer not wired. All three
		// prove the public request reached business validation. A 401 would mean
		// policy admission blocked the login entry point.
		expect([200, 400, 412]).toContain(r.status);
		expect(r.body.toLowerCase()).not.toMatch(
			/authentication required|unauthenticated/,
		);
		if (r.status === 200) {
			const json = JSON.parse(r.body) as { state?: string };
			expect(json.state).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
		}
	});

	test("Authenticate is in the public allowlist (the chicken-and-egg root)", async () => {
		// Without /authenticate being public, no one could ever obtain a
		// bearer in the first place. Probe with bogus credentials so it
		// fails AT THE BUSINESS LAYER (provider not found, identity not
		// resolved) rather than at the auth interceptor — that proves
		// the request reached the handler.
		const r = await rpc("saas.accounts.v1.AuthService", "Authenticate", {
			provider: "fake-provider",
			providerId: "nope",
			providerEmail: "nope@example.com",
		});
		// Validation of the invalid provider must happen in Accounts.
		expect(r.status).toBe(400);
		expect(JSON.parse(r.body).code).toBe("invalid_argument");
	});
});
