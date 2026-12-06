import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { useEffect } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { server } from "@/test/setup";
import { AuthProvider, useAuth } from "../auth";
import {
	getToken,
	refreshToken,
	setRefreshHandler,
	setToken,
} from "../connect/token-store";

const ADMIN = "019f6c01-0001-7000-8000-000000000001";
const TARGET = "019f6c01-0002-7000-8000-000000000002";

function jwt(claims: Record<string, unknown>): string {
	return `h.${btoa(JSON.stringify(claims))}.s`;
}

const adminToken = jwt({ sub: ADMIN, email: "support@example.com" });
const impersonationToken = jwt({ sub: ADMIN, acting: TARGET });

// The probe publishes the two context handles through a mutable holder rather
// than assigning module-scope bindings during render, which is a render-time
// side effect the React compiler rejects.
const handles: {
	enter?: (accessToken: string) => void;
	exit?: () => Promise<void>;
} = {};

function enter(accessToken: string): void {
	if (!handles.enter) throw new Error("probe is not mounted");
	handles.enter(accessToken);
}

function exit(): Promise<void> {
	if (!handles.exit) throw new Error("probe is not mounted");
	return handles.exit();
}

function Probe() {
	const {
		impersonation,
		isAuthenticated,
		enterImpersonation,
		exitImpersonation,
	} = useAuth();
	useEffect(() => {
		handles.enter = enterImpersonation;
		handles.exit = exitImpersonation;
	}, [enterImpersonation, exitImpersonation]);
	return (
		<span data-testid="state">
			{isAuthenticated ? "authed" : "anon"}/
			{impersonation.isImpersonating ? impersonation.subjectId : "self"}
		</span>
	);
}

let refreshQueue: Array<() => Response>;
let logoutCalls: number;
let stopCalls: Array<string | null>;
let stopResponse: () => Response;
let logoutResponse: () => Response;

async function renderAsAdmin() {
	refreshQueue = [];
	logoutCalls = 0;
	stopCalls = [];
	stopResponse = () => HttpResponse.json({ durationSeconds: "42" });
	logoutResponse = () => HttpResponse.json({});
	server.use(
		http.post("/v1/auth/refresh", () => {
			const next = refreshQueue.shift();
			return next ? next() : new HttpResponse(null, { status: 500 });
		}),
		http.post("/v1/auth/logout", () => {
			logoutCalls += 1;
			return logoutResponse();
		}),
		// The host ends no session for an impersonated one (SessionService.End
		// refuses it, as it refuses it a role view): stopping the window is
		// what ends it, and the logout what signs the operator out.
		http.post("/host.session.v1.SessionService/End", () =>
			HttpResponse.json(
				{ code: "permission_denied", message: "an impersonated session cannot end a session" },
				{ status: 403 },
			),
		),
		// The bearer is recorded, not just the call: the stop has to be made by
		// the impersonation session itself for the server to derive which window
		// to close.
		http.post(
			"/saas.accounts.v1.PlatformAdminService/StopImpersonation",
			({ request }) => {
				stopCalls.push(request.headers.get("Authorization"));
				return stopResponse();
			},
		),
	);
	refreshQueue.push(() =>
		HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-1" }),
	);
	render(
		<AuthProvider>
			<Probe />
		</AuthProvider>,
	);
	await waitFor(() =>
		expect(screen.getByTestId("state").textContent).toBe("authed/self"),
	);
}

afterEach(() => {
	cleanup();
	setRefreshHandler(null);
	setToken(null);
	localStorage.clear();
	vi.restoreAllMocks();
});

describe("Impersonation session journey", () => {
	// Entering installs the impersonation token as the active session and names
	// the target, not the admin, as the user being viewed.
	it("enters an impersonated session", async () => {
		await renderAsAdmin();

		act(() => enter(impersonationToken));

		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);
		expect(getToken()).toBe(impersonationToken);
	});

	// Exiting restores the admin's own session from their refresh cookie, which
	// impersonation never touched, and retains no target context.
	it("exits back to the original session with no target context", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		await act(async () => {
			await exit();
		});

		expect(screen.getByTestId("state").textContent).toBe("authed/self");
		expect(getToken()).toBe(adminToken);
		expect(logoutCalls).toBe(0);
	});

	// Swapping which token the browser holds tells the server nothing. The stop
	// must reach the server, bearing the impersonation session's own token, and
	// it must happen before the exchange installs the admin's token — after it,
	// the call would arrive as the admin and name no window to close.
	it("ends the session server-side before restoring the admin token", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		await act(async () => {
			await exit();
		});

		expect(stopCalls).toEqual([`Bearer ${impersonationToken}`]);
		expect(getToken()).toBe(adminToken);
	});

	// A server-side stop that failed must not strand the operator in the
	// target's session — but it must not pass silently either, since a
	// client-only exit is exactly the behaviour this replaces.
	it("still restores the admin session when the stop RPC fails, and reports it", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		stopResponse = () => new HttpResponse(null, { status: 500 });
		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		await act(async () => {
			await expect(exit()).rejects.toThrow(/could not be ended on the server/i);
		});

		expect(screen.getByTestId("state").textContent).toBe("authed/self");
		expect(getToken()).toBe(adminToken);
		expect(logoutCalls).toBe(0);
	});

	// If the admin's own session can no longer be re-established, the exit must
	// not leave the impersonation token installed.
	it("logs out when the original session cannot be restored", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() => new HttpResponse(null, { status: 401 }));
		await act(async () => {
			await exit();
		});

		expect(screen.getByTestId("state").textContent).toBe("anon/self");
		expect(getToken()).toBeNull();
		expect(logoutCalls).toBe(1);
	});

	// An impersonation token has no refresh half, so the 401 that follows its
	// expiry exchanges the ADMIN's cookie. Restoring that session is correct —
	// replaying the request that triggered it is not: it was issued as the
	// target and would execute with the admin's authority, auditing as an
	// ordinary action.
	it("does not replay an impersonated request under the admin's authority", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		// refreshToken() is the exact entry point the transport interceptor and
		// authedFetch use on a 401; both retry only when it yields a token.
		let replayToken: string | null = null;
		await act(async () => {
			replayToken = await refreshToken();
		});

		// The caller gets no token, so the in-flight request fails instead of
		// re-running as the admin...
		expect(replayToken).toBeNull();
		// ...while the admin's own session is restored rather than logged out.
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe("authed/self"),
		);
		expect(logoutCalls).toBe(0);
	});

	// An ordinary session still retries normally — the guard must be scoped to
	// impersonated sessions, not a blanket change to 401 recovery.
	it("still replays an ordinary request after a refresh", async () => {
		await renderAsAdmin();

		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		let replayToken: string | null = null;
		await act(async () => {
			replayToken = await refreshToken();
		});

		expect(replayToken).toBe(adminToken);
	});

	// A transient restore failure must not destroy the admin's session — but only
	// while there is still a session to keep. Nothing was revoked server-side
	// here, so the impersonated token still works and the operator can retry.
	it("keeps the impersonated session when nothing was stopped and the restore is unavailable", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		stopResponse = () => new HttpResponse(null, { status: 500 });
		refreshQueue.push(() => new HttpResponse(null, { status: 503 }));
		await act(async () => {
			await expect(exit()).rejects.toThrow(/could not restore/i);
		});

		expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`);
		expect(getToken()).toBe(impersonationToken);
		expect(logoutCalls).toBe(0);
	});

	// Once the window is closed server-side the browser is holding a token the
	// server has revoked. Keeping it would leave the operator behind a banner
	// reading "Impersonation Active" while every call 401s, so the credentials
	// come down and they sign in again.
	it("tears down the session when the stop succeeded but the restore did not", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() => new HttpResponse(null, { status: 503 }));
		await act(async () => {
			await expect(exit()).rejects.toThrow(/sign in again/i);
		});

		expect(stopCalls).toHaveLength(1);
		expect(screen.getByTestId("state").textContent).toBe("anon/self");
		expect(getToken()).toBeNull();
		expect(logoutCalls).toBe(1);
	});

	// THE SIGN-OUT'S OWN OUTCOME, read rather than discarded.
	//
	// Exiting tears the credentials down and tells the operator to sign in again.
	// If the sign-out itself was not confirmed — the server answers 503 "logout
	// incomplete, retry" — an already-issued access token stays valid until it
	// expires, and local state is cleared either way, so saying nothing presents
	// an unfinished sign-out as a finished one. That was the shape of the defect
	// in every user-facing sign-out control; this is the same defect one layer
	// down, and it is asserted on the message the operator is actually given.
	it("reports an unconfirmed sign-out when leaving an impersonated session", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		// The teardown path is the one that signs out: a restore that SUCCEEDS
		// keeps the admin's own session and never calls it. So the restore fails
		// here, as in the test below, and the only difference between the two is
		// whether the sign-out itself was confirmed.
		logoutResponse = () => new HttpResponse(null, { status: 503 });
		refreshQueue.push(() => new HttpResponse(null, { status: 503 }));
		await act(async () => {
			await expect(exit()).rejects.toThrow(/not confirmed/i);
		});

		expect(logoutCalls).toBe(1);
		expect(getToken()).toBeNull();
	});

	// THE CONTROL: the same teardown with a CONFIRMED sign-out reports the
	// restore failure instead, which is the message that path always gave. So
	// the one above is about the sign-out's outcome and not about tearing down.
	it("reports only the restore failure when the sign-out is confirmed", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		refreshQueue.push(() => new HttpResponse(null, { status: 503 }));
		await act(async () => {
			await expect(exit()).rejects.toThrow(/sign in again/i);
		});
		expect(logoutCalls).toBe(1);
	});

	// An expired or already-revoked window is refused by the server, and there
	// was nothing left to close. Reporting a failed stop there would cry wolf on
	// the one message that has to be trusted.
	it("does not report a failure when the window was already gone", async () => {
		await renderAsAdmin();
		act(() => enter(impersonationToken));
		await waitFor(() =>
			expect(screen.getByTestId("state").textContent).toBe(`authed/${TARGET}`),
		);

		stopResponse = () =>
			HttpResponse.json(
				{ code: "permission_denied", message: "not an impersonated session" },
				{ status: 403 },
			);
		refreshQueue.push(() =>
			HttpResponse.json({ accessToken: adminToken, refreshToken: "refresh-2" }),
		);
		await act(async () => {
			await exit();
		});

		expect(screen.getByTestId("state").textContent).toBe("authed/self");
		expect(getToken()).toBe(adminToken);
	});
});
