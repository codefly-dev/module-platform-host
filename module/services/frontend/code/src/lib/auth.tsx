"use client";

import { atSessionEnd, forgetCastTeams } from "@codefly-dev/saas-ui/casting";
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { startAuthentication } from "@simplewebauthn/browser";
import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useLayoutEffect,
	useMemo,
	useRef,
	useState,
} from "react";
import { completePendingClientAuthorization } from "@/features/auth/model/client-authorization";
import {
	type RoleViewEntry,
	type Session,
	SessionService,
} from "@/gen/host/session/v1/session_pb";
import { AuthService } from "@/gen/saas/accounts/v1/authentication_pb";
import { PlatformAdminService } from "@/gen/saas/accounts/v1/platform_admin_pb";
import { authErrorFromResponse } from "@/lib/auth-errors";
import { safePostLoginDestination } from "@/lib/public-handoff";
import type { OrgRole, PlatformRole } from "./auth-session";
import {
	clearRefreshToken,
	decodeJWTPayload,
	detectImpersonation,
	extractSessionContext,
	type ImpersonationInfo,
	resolveSessionUser,
	storeRefreshToken,
	storeUserEmail,
	storeUserId,
	storeUserName,
} from "./auth-session";
import {
	getToken as getConnectToken,
	isNarrowed,
	markNarrowed,
	refreshToken as refreshConnectToken,
	setToken as setConnectToken,
	setNarrowedRequestRefusedHandler,
	setRefreshHandler,
} from "./connect/token-store";
import { apiTransport } from "./connect/transport";
import {
	personInput,
	type Reopen,
	renewWhileActive,
	reopenOf,
} from "./narrowed-renewal";

const authClient = createClient(AuthService, apiTransport);
const platformAdminClient = createClient(PlatformAdminService, apiTransport);
const sessionClient = createClient(SessionService, apiTransport);
// The host asked about one bearer, as that bearer: off the page's transport,
// whose interceptor would send the installed token instead and answer a 401
// by reporting a refusal again.
const bearerSessionClient = createClient(
	SessionService,
	createConnectTransport({ baseUrl: "/" }),
);

/**
 * Whether the host refuses `bearer` itself: its session interface answers
 * Unauthenticated to it. A module's 401 under a live bearer is the module's
 * refusal of that call, not the end of the session that made it; anything
 * the host could not answer (a network failure, a 5xx) is not a refusal
 * either, so a hiccup never ends a session the person chose.
 */
async function hostRefusesBearer(bearer: string): Promise<boolean> {
	try {
		await bearerSessionClient.current(
			{},
			{ headers: { Authorization: `Bearer ${bearer}` } },
		);
		return false;
	} catch (error) {
		return ConnectError.from(error).code === Code.Unauthenticated;
	}
}

/**
 * Ends the session `bearer` belongs to, and every session opened from it (its
 * role views and casts), on the host (SessionService.End), as that bearer.
 *   - ended: the host ended it.
 *   - gone: the host no longer reads the bearer as a session (Unauthenticated):
 *     it lapsed, or the session was already ended.
 *   - refused: this caller is one the host ends no session for (an
 *     impersonated one): it opened none either, so there is nothing of End's
 *     to do.
 *   - failed: the host could not end it, or did not answer. The session, and
 *     what was opened from it, may still be live.
 * Bounded, so a host that hangs never holds a sign-out or a way back.
 */
async function endSession(
	bearer: string,
): Promise<"ended" | "gone" | "refused" | "failed"> {
	try {
		await bearerSessionClient.end(
			{},
			{ headers: { Authorization: `Bearer ${bearer}` }, timeoutMs: 5000 },
		);
		return "ended";
	} catch (error) {
		const code = ConnectError.from(error).code;
		return code === Code.Unauthenticated
			? "gone"
			: code === Code.PermissionDenied
				? "refused"
				: "failed";
	}
}

// Browser REST is always same-origin. Next/gateway resolves the accounts
// service server-side from Codefly bindings (CONV-004).

// The result of a refresh-cookie exchange. `expired` and `unavailable` are
// deliberately distinct: a revoked/absent session (the backend actively says
// "no") must tear down local state and bounce to login, but a transient outage
// (gateway 5xx, network blip) must NOT — the httpOnly refresh cookie is still
// valid, so logging the user out over a hiccup would be a spurious forced
// re-login. A refresh call cannot tell these apart from a single `null`.
type RefreshOutcome =
	| { status: "ok"; accessToken: string; refreshToken: string }
	| { status: "expired" }
	| { status: "unavailable" };

// Classifies a /v1/auth/refresh response (null = the fetch threw, i.e. network
// failure). Only an explicit 401/403 means the session is gone; every other
// non-2xx (5xx, 429, gateway errors) and a network failure is transient.
// Exported for tests.
export function classifyRefreshStatus(
	res: { ok: boolean; status: number } | null,
): "ok" | "expired" | "unavailable" {
	if (!res) return "unavailable";
	if (res.status === 401 || res.status === 403) return "expired";
	if (!res.ok) return "unavailable";
	return "ok";
}

// Coalesces every concurrent refresh-cookie exchange onto one in-flight request.
// The refresh token rotates on each successful exchange and the backend runs
// OWASP reuse detection: presenting an already-rotated token revokes the entire
// session family. So two exchanges of the SAME cookie in flight at once are
// self-defeating — the second replays a token the first just consumed and trips
// reuse detection, killing the session that was just minted. This is exactly the
// dev-only mid-session bounce (#506): under `codefly run solution` the frontend
// runs `next dev` with React StrictMode, which double-invokes the bootstrap
// effect and fires two concurrent exchanges of the same cookie; the winner mints
// a session, the loser revokes it, and the page bounces to /auth/login the
// moment the short-lived access token first needs refreshing. token-store's
// single-flight only guards the mid-session handler, not the bootstrap (or a
// bootstrap-vs-interceptor race), so the coalescing must live at the exchange
// itself. Cleared on settle, so sequential refreshes (each new access-token
// expiry) still rotate normally.
let inflightExchange: Promise<RefreshOutcome> | null = null;

// Exchanges the httpOnly refresh cookie for a fresh token pair. The body
// carries no token — the backend reads it from the cookie. Never rejects: a
// network failure and a malformed success both resolve to `unavailable` so the
// caller keeps the (still-valid) session rather than treating a hiccup as a
// logout. Concurrent callers share one rotation and observe the same outcome.
// Exported for tests.
//
// Three coordination layers stack on a refresh and none is redundant:
//   1. `inflightExchange` (below) coalesces callers *within this tab* onto one
//      rotation — this is what stops the StrictMode-doubled bootstrap (#506)
//      from firing two exchanges of the same cookie.
//   2. `withRefreshLock` serializes exchanges *across tabs*. Every tab of the
//      origin shares the one httpOnly refresh cookie but not this module's
//      in-memory state, so two tabs whose access tokens lapse together would
//      each rotate the same cookie concurrently — the loser replays a consumed
//      token and trips the identical reuse detection, revoking both tabs. The
//      Web Locks API is the only primitive that serializes across the separate
//      runtimes that share the cookie.
//   3. token-store's `inflightRefresh` coalesces the mid-session handler's
//      teardown/redirect side-effects so two concurrent 401s don't fire two
//      logouts; see connect/token-store.ts. Deleting any one layer reopens a
//      distinct failure, so they must not be "simplified" into each other.
//
// The trailing `.catch` makes the documented "never rejects" contract
// structural rather than a convention the two call sites (bootstrap `.then`,
// handler `await`) silently lean on with no error handling: any future throw —
// synchronous or async — anywhere in the exchange resolves to `unavailable`
// instead of escaping as an unhandled rejection or a thrown `await`.
export function exchangeRefreshCookie(): Promise<RefreshOutcome> {
	if (!inflightExchange) {
		inflightExchange = Promise.resolve()
			.then(() => withRefreshLock(performRefreshExchange))
			.catch((): RefreshOutcome => ({ status: "unavailable" }))
			.finally(() => {
				inflightExchange = null;
			});
	}
	return inflightExchange;
}

// Test seam: drops any in-flight exchange so module-level state cannot bleed
// between test cases (a test that starts an exchange without awaiting it would
// otherwise hand a still-pending promise to the next one). A no-op in normal
// operation, where the `.finally` above already clears the slot on settle.
export function resetRefreshExchangeForTests(): void {
	inflightExchange = null;
}

// Serializes the refresh exchange across every tab sharing the origin's httpOnly
// refresh cookie, via the Web Locks API. The lock is held only for one exchange
// and the platform auto-releases it if the holding tab goes away, so a stuck tab
// delays the others by at most one exchange rather than deadlocking them. When
// the API is unavailable (older runtimes, the test env) the exchange runs
// unguarded: cross-tab coordination is lost, but the in-tab single-flight and
// the backend's reuse detection still stand.
async function withRefreshLock(
	run: () => Promise<RefreshOutcome>,
): Promise<RefreshOutcome> {
	const locks = globalThis.navigator?.locks;
	if (!locks?.request) return run();
	// `request` resolves to whatever the callback returns; the `await` flattens
	// the extra promise layer `run` introduces so the outcome is unwrapped once.
	return await locks.request("codefly_auth_refresh", run);
}

async function performRefreshExchange(): Promise<RefreshOutcome> {
	const res = await fetch("/v1/auth/refresh", {
		method: "POST",
		credentials: "include",
		headers: { "Content-Type": "application/json", "X-Codefly-Cookie-Session": "optional" },
	}).catch(() => null);
	if (res?.status === 204) return { status: "expired" };
	const status = classifyRefreshStatus(res);
	if (status !== "ok") return { status };
	const data = await res!.json().catch(() => null);
	// A 2xx with no token is anomalous, not an authoritative "session gone";
	// treat it as transient so we don't log the user out on a malformed reply.
	if (!data?.accessToken) return { status: "unavailable" };
	return {
		status: "ok",
		accessToken: data.accessToken,
		refreshToken: data.refreshToken,
	};
}

// Whether the provider restores the person's session as a page loads. Every
// page does but the sign-out page, which exists to end it: restoring it first
// made the tab signed in for the moment before the sign-out, which started the
// signed-in reads of the whole shell and then refused them (401) as the
// session ended under them, and rebuilt the page around each change so that it
// signed out a second time with nothing left to present. The sign-out there
// needs no restored session: it presents the refresh cookie, and the server
// ends the session that cookie names with everything opened from it.
// Exported for tests.
export function restoresSessionAtBoot(pathname: string): boolean {
	return pathname !== "/auth/logout";
}

// The authority a session acts with, as one comparable value: whether anyone
// is signed in, who, in which organization, holding what, impersonating whom,
// and for a narrowed session (a role view or a team cast) what narrows it:
// the bearer itself, because each of those is an authority of its own from the
// moment it is installed, or what the host says of a bearer this tab did not
// know to be narrowed. It is a key, never something to show or decide from.
//
// The roles are the installed token's own, not the ones the context shows. The
// context hides them until the host confirms the session (sessionRead), and a
// key built from the shown roles changed when that confirmation arrived: the
// same authority, read as a new one, so everything beneath the boundary was
// discarded and every read of the shell made a second time on each page load.
// Exported for tests.
export function sessionAuthority(
	session: Pick<
		AuthState,
		| "isAuthenticated"
		| "user"
		| "organizationId"
		| "orgRole"
		| "platformRole"
		| "impersonation"
	>,
	narrowed: string,
): string {
	return JSON.stringify([
		session.isAuthenticated,
		session.user?.id,
		session.organizationId,
		session.orgRole,
		session.platformRole,
		session.impersonation.isImpersonating,
		session.impersonation.impersonatorId,
		session.impersonation.subjectId,
		narrowed,
	]);
}

// Where an expired-session redirect sends the browser: back to login, with the
// current location preserved in `next` so sign-in returns here — the same
// contract the server middleware (proxy.ts) uses on a missing session cookie.
// Returns null on an auth page, where a 401 has nothing to preserve and
// re-entering would loop. Exported for tests; the caller performs the nav.
export function expiredSessionLoginTarget(location: {
	pathname: string;
	search: string;
}): string | null {
	if (location.pathname.startsWith("/auth/")) return null;
	return `/auth/login?next=${encodeURIComponent(location.pathname + location.search)}`;
}

// Identity-provider configuration is the Codefly `identity` workspace
// configuration, resolved by the server at request time (readIdentityConfig in
// ./identity-config) and handed to the login page as props. It is never read
// from NEXT_PUBLIC_*: those are inlined when the image is built, and a deployed
// image is built once and configured per environment, so an inlined provider is
// always empty there and the login page offers no way to sign in.
//
// Required for an OAuth provider (IDENTITY_* keys of the group):
//   provider      IDENTITY_PROVIDER        — workos | auth0 | google | oidc
//   authorizeURL  IDENTITY_AUTHORIZE_URL   — hosted authorize endpoint
//   clientID      IDENTITY_CLIENT_ID       — OAuth client id
// Optional:
//   displayName        IDENTITY_DISPLAY_NAME
//   scope              IDENTITY_SCOPE
//   authorizeSelector  IDENTITY_AUTHORIZE_SELECTOR — WorkOS AuthKit selector
//
// The client secret lives ONLY on the backend and is never part of this shape.
export interface IdentityConfig {
	provider?: string;
	authorizeURL?: string;
	clientID?: string;
	displayName?: string;
	scope?: string;
	authorizeSelector?: string;
}

export interface ProviderPreset {
	id: string;
	displayName: string;
	authorizeURL: string;
	clientID: string;
	scope?: string;
	authorizeParams?: Readonly<Record<string, string>>;
}

function identityProvider(config: IdentityConfig): ProviderPreset | null {
	const id = config.provider?.trim().toLowerCase();
	if (!id || id === "fixture" || id === "dev") return null;
	const authorizeURL = config.authorizeURL?.trim();
	const clientID = config.clientID?.trim();
	if (!authorizeURL || !clientID) return null;
	const selector = config.authorizeSelector?.trim();
	// Force upstream account selection so a user with several accounts (e.g.
	// multiple Google identities) chooses which one to sign in with, instead of
	// the IdP silently reusing whichever is already active. WorkOS AuthKit
	// forwards `prompt` to the upstream connection.
	const authorizeParams: Record<string, string> = { prompt: "select_account" };
	if (id === "workos") {
		authorizeParams.provider = selector || "authkit";
	}
	return {
		id,
		displayName:
			config.displayName?.trim() || id[0].toUpperCase() + id.slice(1),
		authorizeURL,
		clientID,
		// Default to the standard OIDC scopes so a minimally-configured provider
		// still returns an id_token carrying email — without it the authorize URL
		// omits scope entirely and accounts rejects the callback with
		// ErrMissingEmail. `groups` stays out: WorkOS AuthKit rejects it as
		// invalid_scope.
		scope: config.scope?.trim() || "openid profile email",
		authorizeParams,
	};
}

export function availableProviders(config: IdentityConfig): ProviderPreset[] {
	const provider = identityProvider(config);
	return provider ? [provider] : [];
}

// Header-injected identity: a customer-operated access gateway authenticates the
// user upstream and stamps a signed JWT header on every request. There is no
// OAuth ceremony and no button to click — the app POSTs to /v1/auth/authenticate
// on load and the accounts login route resolves the header into a session. The
// header is read server-side; the browser only triggers the exchange.
export function isHeaderInjectedProvider(config: IdentityConfig): boolean {
	return config.provider?.trim().toLowerCase() === "header-jwt";
}

// Build the provider's authorize URL for the authorization-code flow.
// State is the server-signed nonce from BeginOAuth. codeChallenge is the SHA-256 of the
// PKCE verifier — empty disables PKCE for callers that don't need it.
// nonce is the OIDC id_token nonce (see deriveOAuthNonce) — empty omits it.
export function buildAuthorizeURL(
	preset: ProviderPreset,
	redirectURI: string,
	state: string,
	codeChallenge?: string,
	nonce?: string,
): string {
	const params = new URLSearchParams({
		response_type: "code",
		client_id: preset.clientID,
		redirect_uri: redirectURI,
		state,
	});
	if (preset.scope) params.set("scope", preset.scope);
	for (const [key, value] of Object.entries(preset.authorizeParams ?? {})) {
		params.set(key, value);
	}
	if (codeChallenge) {
		params.set("code_challenge", codeChallenge);
		params.set("code_challenge_method", "S256");
	}
	if (nonce) params.set("nonce", nonce);
	const joiner = preset.authorizeURL.includes("?") ? "&" : "?";
	return `${preset.authorizeURL}${joiner}${params.toString()}`;
}

// deriveOAuthNonce computes the OIDC id_token nonce bound to a signed OAuth
// state. The provider echoes this value into the id_token; the accounts backend
// recomputes it from the same state on callback and asserts equality, binding
// the id_token to this authorize request (replay/injection defense). The
// derivation — base64url(sha256(state)) — must match accounts OIDCNonceForState.
export async function deriveOAuthNonce(state: string): Promise<string> {
	const digest = await window.crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(state),
	);
	return base64urlEncode(new Uint8Array(digest));
}

// PKCE: cryptographically random verifier + SHA-256 challenge.
// The verifier stays on the client (sessionStorage); the challenge is
// sent to the provider in the authorize URL. On the token-exchange
// hop we hand the verifier to the backend, which forwards it to the
// provider's token endpoint as `code_verifier`. The provider re-hashes
// it and compares — this binds the code redemption to the original
// authorize request and blocks a stolen-code replay.
/**
 * What a sign-out actually achieved.
 *
 * `complete: false` means the server could not finish revoking — it answers 503
 * "logout incomplete, retry" when an access-revocation marker cannot be written
 * — or that nothing answered at all. The refresh family is only revoked when the
 * server returns success, and the refresh cookie is kept in the incomplete case
 * so a retry still has the credential it needs.
 *
 * It is also `false` when the host could not end the session itself
 * (SessionService.End), which is asked first and as the person's own session:
 * a narrowed session's bearer ends only itself. The logout ends the session its
 * refresh cookie names too, with the role views and casts opened from it, so a
 * sign-out that reaches the server without a bearer still ends them.
 */
export interface SignOutResult {
	complete: boolean;
}

export async function newPkce(): Promise<{
	verifier: string;
	challenge: string;
}> {
	// 64 bytes → 86 char base64url, well within the 43–128 RFC range.
	const bytes = new Uint8Array(64);
	if (typeof window !== "undefined" && window.crypto) {
		window.crypto.getRandomValues(bytes);
	}
	const verifier = base64urlEncode(bytes);
	// RFC 7636: code_challenge = BASE64URL(SHA256(ASCII(code_verifier))).
	// The digest is taken over the verifier *string*, not the random bytes it
	// was encoded from. Hashing the raw bytes yields a challenge the provider
	// can never reproduce, because it only ever sees the string — every
	// exchange then fails with "invalid_grant: Invalid code verifier".
	const digest = await window.crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(verifier),
	);
	const challenge = base64urlEncode(new Uint8Array(digest));
	return { verifier, challenge };
}

function base64urlEncode(bytes: Uint8Array): string {
	let s = "";
	for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
	return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * How a narrowed session (a role view or a team cast) ended, when it ended
 * without the person asking. A person acting as less than themselves must
 * never find themselves silently acting as themselves again, so the end is
 * said, named, and (for an expiry) left for them to act on.
 *   - expired: the narrowed credential stopped being accepted. Nothing more is
 *     done in that session, and the person's own session is NOT installed until
 *     they ask for it (exitRoleView).
 *   - reloaded: the narrowed bearer this tab kept had lapsed by the time the
 *     page booted again, so there was nothing left to act as. The boot falls
 *     back to the refresh cookie, which is the person's own: they are back in
 *     their own session and are told so.
 * `as` is what the session acted as, in the words it was opened with.
 */
export interface NarrowedSessionEnd {
	reason: "expired" | "reloaded";
	as: string;
}

/**
 * A narrowed session the host definitively refused to reopen (or whose
 * person's own session ended, leaving nothing to reopen it from): it is still
 * live, and ends at `endsAt` (this tab's wall clock, epoch ms). The person is
 * told as soon as the refusal is known, not by the first request after it
 * lapsed. Cleared by installing any token.
 */
export interface NarrowedSessionEnding {
	as: string;
	endsAt: number;
}

/**
 * The narrowed session this tab has open, kept PER TAB (sessionStorage) so a
 * reload or a hard navigation keeps the person acting as what they chose,
 * until they stop (exitRoleView) or the credential lapses. A narrowed session
 * is access-only by design — it has no refresh half — so this bearer is the
 * only thing that can carry it across a boot: the refresh cookie would mint
 * the person's own session, silently widening them back to everything they
 * hold, which is the one thing a cast exists not to do. The bearer is kept
 * for the tab's life only, never in localStorage, never shared across tabs.
 */
const NARROWED_SESSION_KEY = "codefly_narrowed_session";

interface KeptNarrowedSession {
	/** The narrowed bearer; absent once it lapsed, leaving only what it acted as, for the notice. */
	bearer?: string;
	as: string;
	/** When this tab installed the bearer, on its own wall clock (Date.now()): what times its renewal across a reload. */
	since?: number;
	/** When the host said the session ends on its own (`expires_at_unix`, Unix seconds), once it said: the bearer is not booted into past it. */
	expiresAt?: number;
}

function keepNarrowedSession(kept: KeptNarrowedSession) {
	sessionStorage.setItem(NARROWED_SESSION_KEY, JSON.stringify(kept));
}

function forgetNarrowedSession() {
	sessionStorage.removeItem(NARROWED_SESSION_KEY);
}

/**
 * What this tab kept, split by whether its bearer is still within its own
 * `exp`: a live one is installed again by the boot, a lapsed one (or one kept
 * with no bearer at all) is only named, in the notice that the reload ended
 * it. The clock check is a courtesy to avoid booting into a credential the
 * host will refuse anyway; the host still decides, and a refused bearer ends
 * the session the way any expiry does (the token store reports it).
 */
export function readKeptNarrowedSession(): {
	live?: { bearer: string; as: string; since?: number; expiresAt?: number };
	lapsed?: string;
} {
	const raw = sessionStorage.getItem(NARROWED_SESSION_KEY);
	if (!raw) return {};
	let kept: KeptNarrowedSession;
	try {
		const parsed: unknown = JSON.parse(raw);
		kept =
			typeof parsed === "object" &&
			parsed !== null &&
			typeof (parsed as KeptNarrowedSession).as === "string"
				? (parsed as KeptNarrowedSession)
				: { as: raw };
	} catch {
		kept = { as: raw };
	}
	if (!kept.bearer) return { lapsed: kept.as };
	const exp = decodeJWTPayload(kept.bearer).exp;
	if (typeof exp !== "number" || exp * 1000 <= Date.now())
		return { lapsed: kept.as };
	// The end the host stated, which the token's own window may outlast.
	const expiresAt =
		typeof kept.expiresAt === "number" && kept.expiresAt > 0
			? { expiresAt: kept.expiresAt }
			: {};
	if (expiresAt.expiresAt && expiresAt.expiresAt * 1000 <= Date.now())
		return { lapsed: kept.as };
	const since = typeof kept.since === "number" ? { since: kept.since } : {};
	return { live: { bearer: kept.bearer, as: kept.as, ...since, ...expiresAt } };
}

interface AuthState {
	user: { id: string; email?: string; name?: string } | null;
	narrowedSessionEnd: NarrowedSessionEnd | null;
	narrowedSessionEnding?: NarrowedSessionEnding | null;
	accessToken: string | null;
	organizationId?: string;
	platformRole?: PlatformRole;
	orgRole?: OrgRole;
	impersonation: ImpersonationInfo;
	isLoading: boolean;
	isAuthenticated: boolean;
	mfaRequired?: boolean;
}

interface AuthContextType extends AuthState {
	/**
	 * What the host says this session is (`Session.Current`). "reading" (in
	 * flight, including after every token swap) and "failed" both mean the
	 * session is NOT confirmed: `platformRole` and `orgRole` are then undefined
	 * and `castTeamId` is empty, because an unconfirmed session is never
	 * presented as the widest thing it might be. Only "confirmed" says the
	 * rest of this block is the host's answer.
	 */
	sessionRead: "reading" | "failed" | "confirmed";
	/**
	 * The authority this session acts with, as one comparable value
	 * (sessionAuthority). It changes when the authority does, and not when the
	 * host confirms the session it already is. A key for what must not outlive
	 * an authority; never read for what the session holds.
	 */
	authority: string;
	/**
	 * What the host says the installed session is (`Session.Current`), asked
	 * once per installed token and shared by everything on the page that needs
	 * the answer: the provider reads it to confirm the session, and a second
	 * reader that asked the host itself made the same call again on every page
	 * load. `again` asks the host anew when the answer it gave is no longer one
	 * to rely on (the session reached its stated end); it still joins a read in
	 * flight. A read that failed is not kept.
	 */
	hostSession: (again?: boolean) => Promise<Session>;
	/** The team a confirmed session is cast onto (`cast_team_id`), else empty. A cast holds none of the person's roles: they read as undefined. */
	castTeamId: string;
	/** The role view a confirmed session was opened with, else empty. */
	roleView: RoleViewEntry[];
	// Dev / fixture path — caller supplies an already-trusted identity.
	// Used by the dev-admin fixture and local-only tooling. In production
	// the OAuth redirect flow (signInWith) is the only path.
	// Resolves true when a normal session was issued and the caller should
	// navigate, false when the browser has been moved elsewhere instead — into
	// the MFA challenge continuation, or back to a registered client waiting on
	// an authorization code.
	login: (
		provider: string,
		providerId: string,
		email: string,
	) => Promise<boolean>;
	// Header-injected identity path. POSTs to /v1/auth/authenticate with no
	// credential in the body — the accounts login route reads the gateway-injected
	// JWT header server-side. Resolves true when a session was issued and the
	// caller should navigate, false when the browser has been moved elsewhere
	// instead — the MFA challenge, or a registered client's redirect.
	loginWithHeaderInjected: () => Promise<boolean>;
	// Kicks off the OAuth authorization-code flow by redirecting the
	// browser to the provider's hosted login. The callback page completes
	// the handshake. Async because we mint a server-signed state via
	// BeginOAuth before the redirect.
	signInWith: (preset: ProviderPreset, destination?: string) => Promise<void>;
	// Completes the OAuth flow from /auth/callback: POSTs the code to the
	// backend, stores the returned tokens, redirects to the post-login
	// destination (or "/").
	completeOAuth: (code: string, state: string) => Promise<void>;
	// Completes the durable one-use login transaction created after primary
	// authentication. The opaque transaction stays in sessionStorage, never
	// in a URL, cookie, or long-lived browser storage.
	completeMFA: (code: string) => Promise<void>;
	completeMFAWithPasskey: () => Promise<void>;
	cancelMFA: () => void;
	// Reports whether the sign-out COMPLETED. An incomplete one (the server
	// answers 503 "logout incomplete, retry") leaves an unmarked access token
	// valid until it expires, so a caller that presents sign-out to a person must
	// not present it as finished. Callers free to ignore it still get the local
	// state cleared; what they lose is only the ability to say so.
	logout: () => Promise<SignOutResult>;
	switchOrganization: (organizationId: string) => Promise<void>;
	// Installs an impersonation access token as the active session. The admin's
	// own refresh cookie is untouched, so it remains the way back out.
	enterImpersonation: (accessToken: string) => void;
	// Leaves an impersonated session by re-exchanging the admin's refresh cookie.
	// The restored session is minted from that cookie alone, so it carries no
	// trace of the target; a cookie that no longer works logs out rather than
	// leaving the impersonation token installed.
	exitImpersonation: () => Promise<void>;
	// Installs the session of a role view or a team cast the host opened
	// (SessionService OpenRoleView / OpenTeamCast) as the active one. The
	// authority recorded it, not this browser; it narrows what the session is
	// issued and is never widened. `as` says what it acts as, in words, for the
	// notice if it ends without the person asking.
	enterRoleView: (accessToken: string, as: string) => void;
	// Returns to all of the person's roles by re-exchanging the refresh cookie,
	// which a narrowed session never touched. Also the way out of an expired
	// narrowed session: the full session is installed only by this.
	exitRoleView: () => Promise<void>;
	// Acknowledges a narrowed session that a reload ended.
	dismissNarrowedSessionEnd: () => void;
	getToken: () => string | null;
}

const NO_VIEW: RoleViewEntry[] = [];

// The host could not be reached or answered for now: a renewal is asked again.
const TRANSIENT = new Set([
	Code.Unknown,
	Code.Unavailable,
	Code.DeadlineExceeded,
	Code.ResourceExhausted,
	Code.Aborted,
	Code.Internal,
]);

const AuthContext = createContext<AuthContextType | null>(null);

// finishSignIn sends the browser wherever this sign-in was for. A registered
// client waiting on an authorization code takes precedence over the in-app
// destination: the person started on the client's behalf, and the host's own
// session — just established above — is what authorizes the code it receives.
async function finishSignIn(accessToken: string | null) {
	// Deliberately not caught: a client that asked for this sign-in and did not
	// get its code has to be told. Swallowing the failure navigates the person
	// into the product as though nothing happened while the client waits on a
	// redirect that never arrives. The session is already established, so the
	// caller surfaces the error and the request stays pending.
	const handedOff = await completePendingClientAuthorization(accessToken);
	const dest = safePostLoginDestination(
		sessionStorage.getItem("post_login_destination") ?? "/",
	);
	sessionStorage.removeItem("post_login_destination");
	if (handedOff || typeof window === "undefined") return;
	window.location.replace(dest);
}

export function AuthProvider({ children }: { children: ReactNode }) {
	const [state, setState] = useState<AuthState>({
		user: null,
		accessToken: null,
		impersonation: { isImpersonating: false },
		narrowedSessionEnd: null,
		isLoading: true,
		isAuthenticated: false,
	});

	const getToken = useCallback(() => state.accessToken, [state.accessToken]);

	// What the installed narrowed session acts as, for the notice when it ends.
	// Whether a 401 may be repaired is NOT decided from here: the token store
	// decides per request, from the bearer that request carried.
	const narrowedAsRef = useRef("");
	// When the installed narrowed bearer was installed, on this tab's monotonic
	// (`at`) and wall (`since`) clocks: its renewal is timed from here, never
	// from the host's clock.
	const installedRef = useRef<{
		bearer: string;
		at: number;
		since: number;
	} | null>(null);
	// Narrowed bearers whose end the host already said: never renewed after.
	const endedRef = useRef(new Set<string>());
	// The person's input in this tab, heard for the provider's life: what
	// says a narrowed session was used since it was installed, however late
	// its renewal is armed (narrowed-renewal).
	const [input] = useState(personInput);
	useEffect(() => input.listen(), [input]);

	// The host's answer to Session.Current, keyed by the token it was read for
	// (see sessionRead below).
	const [read, setRead] = useState<
		| { token: string; failed: true }
		| {
				token: string;
				failed?: false;
				castTeamId: string;
				roleView: RoleViewEntry[];
				/** When the session ends on its own (`expires_at_unix`, Unix seconds); 0 when the host states none. */
				expiresAt: number;
		  }
	>({ token: "", failed: true });

	const applyAccessToken = useCallback(
		(accessToken: string, userId?: string, email?: string) => {
			const { organizationId, platformRole, orgRole } =
				extractSessionContext(accessToken);
			const impersonation = detectImpersonation(accessToken);
			setConnectToken(accessToken);
			// Set a lightweight presence cookie so the Next middleware can
			// short-circuit the "redirect to /auth/login" UX path. The real
			// auth check is still the backend sidecar — this cookie's
			// contents are not trusted anywhere server-side.
			if (typeof document !== "undefined") {
				// Secure omitted over plaintext http so local dev (http://localhost)
				// can still set the cookie; a Secure cookie is dropped on http.
				const secure =
					typeof window !== "undefined" && window.location.protocol === "https:"
						? "; Secure"
						: "";
				document.cookie = `codefly_session=1; path=/; SameSite=Lax${secure}`;
			}
			// Resolve the presentational identity (email + name), persisting each
			// resolved value so the next reload finds it after a refresh-token
			// round-trip that mints a claim-less access token.
			const sessionUser = resolveSessionUser(accessToken, { userId, email });
			if (sessionUser.id) storeUserId(sessionUser.id);
			if (sessionUser.email) storeUserEmail(sessionUser.email);
			if (sessionUser.name) storeUserName(sessionUser.name);
			setState({
				user: sessionUser,
				accessToken,
				// Installing any token answers an expired narrowed session: either the
				// person asked for their own back (exitRoleView), or they opened
				// another narrowed one. A reload's notice is set after this by boot.
				narrowedSessionEnd: null,
				organizationId,
				platformRole,
				orgRole,
				impersonation,
				isLoading: false,
				isAuthenticated: true,
			});
		},
		[],
	);

	const setTokens = useCallback(
		(
			accessToken: string,
			refreshToken: string,
			userId?: string,
			email?: string,
		) => {
			storeRefreshToken(refreshToken);
			applyAccessToken(accessToken, userId, email);
		},
		[applyAccessToken],
	);

	// Serialize exchanges in the browser. If two UI actions are queued before
	// React can disable the selector, each request uses the token installed by
	// the previous exchange and the final selection wins deterministically.
	const organizationSwitchQueue = useRef<Promise<void>>(Promise.resolve());
	const switchOrganization = useCallback(
		(organizationId: string): Promise<void> => {
			if (!organizationId) {
				return Promise.reject(new Error("Organization is required"));
			}
			const operation = organizationSwitchQueue.current
				.catch(() => undefined)
				.then(async () => {
					const response = await authClient.switchOrganization({
						organizationId,
					});
					if (!response.accessToken) {
						throw new Error("Organization exchange returned no access token");
					}
					applyAccessToken(response.accessToken);
				});
			organizationSwitchQueue.current = operation;
			return operation;
		},
		[applyAccessToken],
	);

	const beginMFA = useCallback(
		(data: Record<string, unknown>, email?: string) => {
			const token = data.mfaToken;
			if (typeof token !== "string" || token.length < 32) {
				throw new Error(
					"Authentication required MFA but returned no login transaction",
				);
			}
			sessionStorage.setItem("codefly_mfa_login_token", token);
			const user = data.user as
				| { uuid?: string; primaryEmail?: string }
				| undefined;
			setState({
				user: user?.uuid
					? { id: user.uuid, email: user.primaryEmail ?? email }
					: null,
				accessToken: null,
				impersonation: { isImpersonating: false },
				narrowedSessionEnd: null,
				isLoading: false,
				isAuthenticated: false,
				mfaRequired: true,
			});
			window.location.replace("/auth/mfa");
		},
		[],
	);

	const login = useCallback(
		async (provider: string, providerId: string, email: string) => {
			const res = await fetch("/v1/auth/authenticate", {
				method: "POST",
				credentials: "include", // receive the httpOnly refresh-token cookie
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					provider,
					device_info: navigator.userAgent.slice(0, 512),
					fixture: { token: providerId },
				}),
			});
			if (!res.ok) throw new Error("Authentication failed");
			const data = await res.json();
			if (data.mfaRequired) {
				beginMFA(data, data.user?.primaryEmail ?? email);
				return false;
			}
			setTokens(
				data.accessToken,
				data.refreshToken,
				data.user?.uuid,
				data.user?.primaryEmail ?? email,
			);
			return !(await completePendingClientAuthorization(
				data.accessToken ?? null,
			));
		},
		[beginMFA, setTokens],
	);

	const loginWithHeaderInjected = useCallback(async () => {
		const res = await fetch("/v1/auth/authenticate", {
			method: "POST",
			credentials: "include", // receive the httpOnly refresh-token cookie
			headers: { "Content-Type": "application/json" },
			// No credential in the body: the accounts login route reads the
			// gateway-injected JWT header server-side. It is the only trusted
			// source, so a body-supplied credential is stripped there anyway.
			body: JSON.stringify({
				provider: "header-jwt",
				device_info: navigator.userAgent.slice(0, 512),
			}),
		});
		if (!res.ok) throw await authErrorFromResponse(res);
		const data = await res.json();
		if (data.mfaRequired) {
			beginMFA(data, data.user?.primaryEmail);
			return false;
		}
		setTokens(
			data.accessToken,
			data.refreshToken,
			data.user?.uuid,
			data.user?.primaryEmail,
		);
		return !(await completePendingClientAuthorization(
			data.accessToken ?? null,
		));
	}, [beginMFA, setTokens]);

	// OAuth redirect kickoff. Asks the backend for a server-signed state,
	// generates a PKCE verifier+challenge, and sends the browser to the
	// provider's hosted login. The callback page completes the handshake.
	//
	// Two-layer CSRF protection: server requires and validates the state
	// signature on callback, while the browser also checks sessionStorage,
	// and PKCE binds the code redemption to this specific browser session
	// (so a stolen code can't be redeemed elsewhere).
	//
	const signInWith = useCallback(
		async (preset: ProviderPreset, destination?: string) => {
			const providerID = preset.id;
			const redirectURI = `${window.location.origin}/auth/callback`;
			const pkce = await newPkce();

			const res = await fetch("/v1/auth/oauth/begin", {
				method: "POST",
				credentials: "include",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					provider: providerID,
					redirect_uri: redirectURI,
				}),
			});
			if (!res.ok) throw new Error(`BeginOAuth failed: ${res.status}`);
			const data = await res.json();
			if (typeof data.state !== "string" || data.state.length === 0) {
				throw new Error("BeginOAuth returned no signed state");
			}
			const state = data.state;

			// Sent for every provider. `nonce` is a standard OIDC authorize
			// parameter, so a provider that doesn't validate it (e.g. WorkOS,
			// whose id_token the backend never nonce-checks) simply ignores it.
			const nonce = await deriveOAuthNonce(state);

			sessionStorage.setItem(`oauth_state_${providerID}`, state);
			sessionStorage.setItem(`oauth_pkce_${providerID}`, pkce.verifier);
			sessionStorage.setItem("oauth_provider", providerID);
			sessionStorage.setItem("oauth_redirect_uri", redirectURI);
			sessionStorage.setItem(
				"post_login_destination",
				safePostLoginDestination(destination ?? "/"),
			);
			window.location.href = buildAuthorizeURL(
				preset,
				redirectURI,
				state,
				pkce.challenge,
				nonce,
			);
		},
		[],
	);

	// OAuth callback completion. Verifies state client-side, then POSTs
	// {code, redirect_uri, state, code_verifier} to /v1/auth/authenticate.
	// Server independently re-validates state (signature + binding) and
	// forwards code_verifier to the provider's token endpoint for PKCE.
	const completeOAuth = useCallback(
		async (code: string, state: string) => {
			const providerID = sessionStorage.getItem("oauth_provider");
			const redirectURI = sessionStorage.getItem("oauth_redirect_uri");
			if (!providerID || !redirectURI) {
				throw new Error("OAuth state missing — start sign-in again");
			}
			const expectedState = sessionStorage.getItem(`oauth_state_${providerID}`);
			if (!expectedState || expectedState !== state) {
				throw new Error("OAuth state mismatch — possible CSRF attack");
			}
			const codeVerifier =
				sessionStorage.getItem(`oauth_pkce_${providerID}`) ?? "";

			const res = await fetch("/v1/auth/authenticate", {
				method: "POST",
				credentials: "include", // receive the httpOnly refresh-token cookie
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					provider: providerID,
					device_info: navigator.userAgent.slice(0, 512),
					oauth_code: {
						code,
						redirect_uri: redirectURI,
						state,
						code_verifier: codeVerifier,
					},
				}),
			});
			if (!res.ok) {
				throw await authErrorFromResponse(res);
			}
			const data = await res.json();

			// Clean up the one-shot state tokens so a later refresh doesn't
			// accidentally replay them.
			sessionStorage.removeItem(`oauth_state_${providerID}`);
			sessionStorage.removeItem(`oauth_pkce_${providerID}`);
			sessionStorage.removeItem("oauth_provider");
			sessionStorage.removeItem("oauth_redirect_uri");

			if (data.mfaRequired) {
				beginMFA(data, data.user?.primaryEmail);
				return;
			}
			setTokens(
				data.accessToken,
				data.refreshToken,
				data.user?.uuid,
				data.user?.primaryEmail,
			);

			await finishSignIn(data.accessToken ?? null);
		},
		[beginMFA, setTokens],
	);

	const completeMFA = useCallback(
		async (code: string) => {
			const token = sessionStorage.getItem("codefly_mfa_login_token");
			if (!token) throw new Error("MFA login expired — start sign-in again");
			const res = await fetch("/v1/auth/mfa/complete", {
				method: "POST",
				credentials: "include",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ mfa_token: token, code }),
			});
			if (!res.ok) {
				throw new Error("That code was not accepted. Check it and try again.");
			}
			const data = await res.json();
			sessionStorage.removeItem("codefly_mfa_login_token");
			setTokens(
				data.accessToken,
				data.refreshToken,
				data.user?.uuid,
				data.user?.primaryEmail,
			);

			await finishSignIn(data.accessToken ?? null);
		},
		[setTokens],
	);

	const completeMFAWithPasskey = useCallback(async () => {
		const token = sessionStorage.getItem("codefly_mfa_login_token");
		if (!token) throw new Error("MFA login expired — start sign-in again");

		const beginResponse = await fetch("/v1/auth/mfa/webauthn/begin", {
			method: "POST",
			credentials: "include",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ mfa_token: token }),
		});
		if (!beginResponse.ok) {
			throw new Error("No passkey is available for this sign-in.");
		}
		const begin = await beginResponse.json();
		const ceremonyToken = begin.ceremonyToken ?? begin.ceremony_token;
		const optionsJSON =
			begin.publicKeyOptionsJson ?? begin.public_key_options_json;
		if (typeof ceremonyToken !== "string" || typeof optionsJSON !== "string") {
			throw new Error(
				"The passkey challenge was incomplete. Start sign-in again.",
			);
		}

		let credential: unknown;
		try {
			credential = await startAuthentication({
				optionsJSON: JSON.parse(optionsJSON),
			});
		} catch (error) {
			if (error instanceof DOMException && error.name === "NotAllowedError") {
				throw new Error("Passkey verification was cancelled or timed out.");
			}
			throw error;
		}

		const completeResponse = await fetch("/v1/auth/mfa/webauthn/complete", {
			method: "POST",
			credentials: "include",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				mfa_token: token,
				ceremony_token: ceremonyToken,
				credential_response_json: JSON.stringify(credential),
			}),
		});
		if (!completeResponse.ok) {
			throw new Error("That passkey was not accepted. Start sign-in again.");
		}
		const data = await completeResponse.json();
		sessionStorage.removeItem("codefly_mfa_login_token");
		setTokens(
			data.accessToken,
			data.refreshToken,
			data.user?.uuid,
			data.user?.primaryEmail,
		);

		await finishSignIn(data.accessToken ?? null);
	}, [setTokens]);

	const cancelMFA = useCallback(() => {
		sessionStorage.removeItem("codefly_mfa_login_token");
		sessionStorage.removeItem("post_login_destination");
		setState((current) => ({ ...current, user: null, mfaRequired: false }));
		window.location.replace("/auth/login");
	}, []);

	const logout = useCallback(async (): Promise<SignOutResult> => {
		narrowedAsRef.current = "";
		forgetNarrowedSession();
		// What this tab kept to switch casts from is the person's, never the next one's.
		forgetCastTeams();
		// Always hit logout so the server clears the httpOnly refresh cookie, even
		// if we have no access token in memory. The refresh token is read from the
		// cookie server-side (no body token needed).
		//
		// The OUTCOME is observed. This swallowed every failure, so a 503 saying
		// "logout incomplete, retry" cleared the local state and rendered a
		// finished sign-out while an unmarked access token stayed valid — the
		// product asserting something the server had just refused to assert. A
		// network failure counts as incomplete for the same reason: nothing
		// confirmed the session ended.
		//
		// The session itself is ended first, on the host (SessionService.End),
		// which is what ends the role views and casts opened from it: the logout
		// below revokes the refresh family and the presented session's access
		// tokens, and a cast is a family of its own. End comes first because the
		// logout leaves no bearer End would accept. It is the person's OWN
		// session that is ended: inside a narrowed one, or when the installed
		// bearer lapsed, its bearer is read from the refresh cookie for that one
		// ask and never installed. An End the host could not perform is an
		// incomplete sign-out, as a failed logout is: something may still be live.
		let ended = true;
		// The bearer the logout is presented with: none once End ended it, since
		// an ended bearer is unauthenticated everywhere and End already revoked
		// what the logout would revoke for it.
		// Read from the token store at the call, as the way back from a cast
		// reads it: the bearer installed NOW, never the one a caller's render
		// captured. A sign-out through a closure from before the session was
		// installed presented no bearer, so End was never asked and every cast
		// opened from the session stayed live.
		let present = getConnectToken();
		if (present) {
			const installed = present;
			let own: string | null = isNarrowed(installed) ? null : installed;
			let outcome = own ? await endSession(own) : "gone";
			if (outcome === "gone") {
				const fresh = await exchangeRefreshCookie();
				if (fresh.status === "ok") {
					own = fresh.accessToken;
					outcome = await endSession(own);
				} else if (fresh.status === "unavailable") {
					outcome = "failed";
				}
			}
			if (outcome === "ended") {
				present = null;
			} else {
				if (own) present = own;
				// The person's own session was not ended, so the narrowed one this
				// tab holds did not end with it: it is ended as itself.
				if (isNarrowed(installed) && (await endSession(installed)) === "failed")
					outcome = "failed";
			}
			ended = outcome !== "failed";
		}
		let complete = false;
		try {
			const response = await fetch("/v1/auth/logout", {
				method: "POST",
				credentials: "include",
				// No body, as the refresh sends none: the server reads the
				// credential from the cookie. A sign-out that presents nothing
				// at all (no cookie, no bearer: nobody is signed in on this
				// browser) is said to be optional, and is answered as done
				// rather than refused as a request missing its credential.
				headers: {
					"Content-Type": "application/json",
					"X-Codefly-Cookie-Session": "optional",
					...(present ? { Authorization: `Bearer ${present}` } : {}),
				},
			});
			complete = response.ok && ended;
		} catch {
			complete = false;
		}
		// The local state is cleared either way: the person asked to sign out, and
		// leaving them signed in HERE would neither end the session nor tell them
		// anything. The server keeps the refresh cookie on an incomplete sign-out,
		// so the retry credential survives this.
		clearRefreshToken();
		sessionStorage.removeItem("codefly_mfa_login_token");
		setConnectToken(null);
		if (typeof document !== "undefined") {
			document.cookie = "codefly_session=; path=/; SameSite=Lax; Max-Age=0";
		}
		setState({
			user: null,
			accessToken: null,
			impersonation: { isImpersonating: false },
			narrowedSessionEnd: null,
			isLoading: false,
			isAuthenticated: false,
		});
		return { complete };
	}, []);

	const enterImpersonation = useCallback(
		(accessToken: string) => {
			if (!accessToken)
				throw new Error("Impersonation returned no access token");
			applyAccessToken(accessToken);
		},
		[applyAccessToken],
	);

	const enterRoleView = useCallback(
		(accessToken: string, as: string) => {
			if (!accessToken)
				throw new Error("Opening a role view returned no session");
			// Marked before it is installed, so no request can be sent with it
			// while the store does not yet know it is narrowed.
			markNarrowed(accessToken);
			applyAccessToken(accessToken);
			narrowedAsRef.current = as;
			const since = Date.now();
			installedRef.current = {
				bearer: accessToken,
				at: performance.now(),
				since,
			};
			keepNarrowedSession({ bearer: accessToken, as, since });
		},
		[applyAccessToken],
	);

	// Opens the same narrowed session again from the person's own session (the
	// refresh cookie, which a narrowed session never touched), and installs it
	// in place of `bearer`: what the person kept using is not cut off by its
	// cap (narrowed-renewal). The person's own bearer is used for that one ask
	// and never installed. The host decides the ask as it decided the first; a
	// refusal throws and the session lapses as it would have.
	const renewNarrowed = useCallback(
		async (bearer: string, reopen: Reopen, live: () => boolean) => {
			// A definitive refusal: the session is not renewed, so the person is
			// told now when it ends, rather than by the first request after.
			const sayEnding = () => {
				if (
					!live() ||
					endedRef.current.has(bearer) ||
					getConnectToken() !== bearer
				)
					return;
				const { exp, iat } = decodeJWTPayload(bearer);
				const installed = installedRef.current;
				const endsAt =
					installed?.bearer === bearer &&
					typeof exp === "number" &&
					typeof iat === "number"
						? installed.since + (exp - iat) * 1000
						: typeof exp === "number"
							? exp * 1000
							: Date.now();
				const as = narrowedAsRef.current;
				setState((s) =>
					s.narrowedSessionEnd
						? s
						: { ...s, narrowedSessionEnding: { as, endsAt } },
				);
			};
			const own = await exchangeRefreshCookie();
			// The person's own session ended: there is nothing to reopen from.
			if (own.status === "expired") return sayEnding();
			if (own.status !== "ok")
				throw new Error("your own session could not be read");
			const headers = { Authorization: `Bearer ${own.accessToken}` };
			let session: { bearer: string; expiresAtUnix?: bigint };
			try {
				session =
					"teamId" in reopen
						? await bearerSessionClient.openTeamCast(
								{ teamId: reopen.teamId },
								{ headers },
							)
						: await bearerSessionClient.openRoleView(reopen, { headers });
			} catch (error) {
				// Only a failure to reach the host is asked again; its refusal is
				// final: the session lapses, and the person is told when.
				if (TRANSIENT.has(ConnectError.from(error).code)) throw error;
				return sayEnding();
			}
			// Installed only if the session it renews is still the one in this
			// tab, has not lapsed, and was not said to have ended meanwhile: an
			// ended session is never brought back.
			if (
				!session.bearer ||
				!live() ||
				endedRef.current.has(bearer) ||
				getConnectToken() !== bearer
			)
				return;
			markNarrowed(session.bearer, bearer);
			// The same session, opened again: what the host said it is carries to
			// the new bearer until the host's own reading of it lands.
			// Its end is the new session's own, as the host just stated it.
			setRead((prev) =>
				prev.token === bearer && !prev.failed
					? {
							...prev,
							token: session.bearer,
							expiresAt: Number(session.expiresAtUnix ?? 0),
						}
					: prev,
			);
			const since = Date.now();
			installedRef.current = {
				bearer: session.bearer,
				at: performance.now(),
				since,
			};
			applyAccessToken(session.bearer);
			keepNarrowedSession({
				bearer: session.bearer,
				as: narrowedAsRef.current,
				since,
			});
		},
		[applyAccessToken],
	);

	const exitRoleView = useCallback(async () => {
		const outcome = await exchangeRefreshCookie();
		if (outcome.status !== "ok") {
			throw new Error("Could not restore your session — please try again.");
		}
		// The narrowed session being left is ended on the host, as itself
		// (SessionService.End: the way back from a cast), rather than dropped
		// and left live until it lapses; the session it was opened from is
		// untouched. One the host no longer reads is already over. One the host
		// could not end is not left: the person stays in it and asks again,
		// rather than being told they are back while it is still live.
		const left = getConnectToken();
		if (left && isNarrowed(left) && (await endSession(left)) === "failed") {
			throw new Error(
				"This view could not be ended on the server, so you are still in it — please try again.",
			);
		}
		narrowedAsRef.current = "";
		forgetNarrowedSession();
		setTokens(outcome.accessToken, outcome.refreshToken);
	}, [setTokens]);

	const dismissNarrowedSessionEnd = useCallback(() => {
		setState((s) =>
			s.narrowedSessionEnd ? { ...s, narrowedSessionEnd: null } : s,
		);
	}, []);

	const exitImpersonation = useCallback(async () => {
		// Ending the window server-side is what makes the impersonation bearer
		// stop working. The exchange below only changes which token this browser
		// holds, so it cannot be the whole of "stop": anything that captured the
		// bearer would keep acting as the target for the rest of its TTL.
		//
		// The call is bounded and never blocks the way out. A hung backend must
		// not hold the operator inside the target's session, which is the state
		// this whole flow exists to leave.
		let stopped = false;
		let stopFailed = false;
		try {
			await platformAdminClient.stopImpersonation({}, { timeoutMs: 5000 });
			stopped = true;
		} catch (error) {
			// Unauthenticated or PermissionDenied means the server no longer
			// accepts this session — an expired or already-revoked window. There
			// was nothing left to close, so reporting a failed stop would be
			// crying wolf on the one message that has to be trusted.
			const code = ConnectError.from(error).code;
			stopFailed =
				code !== Code.Unauthenticated && code !== Code.PermissionDenied;
		}

		const outcome = await exchangeRefreshCookie();
		if (outcome.status === "ok") {
			setTokens(outcome.accessToken, outcome.refreshToken);
			if (stopFailed) {
				throw new Error(
					"Returned to your admin session, but the impersonation session could not be ended on the server — it stays valid until it expires.",
				);
			}
			return;
		}
		// Leaving the impersonated session installed is only safe while it still
		// works. Once the stop succeeded the browser is holding a token the
		// server has revoked, so keeping it would strand the operator behind a
		// banner that says "Impersonation Active" while every call 401s. Tear the
		// credentials down instead and let them sign in again.
		//
		// A transient failure with no server-side stop is the opposite case: the
		// httpOnly refresh cookie is untouched and almost certainly still valid,
		// so turning a hiccup into a re-authentication would be the worse
		// outcome. Surface it and leave the session intact to retry.
		if (outcome.status === "unavailable" && !stopped) {
			throw new Error("Could not restore your session — please try again.");
		}
		// The sign-out's OWN outcome, read rather than discarded. `logout()`
		// reports incompleteness — the server answered 503 "logout incomplete,
		// retry", or nothing answered — and this told the operator to sign in
		// again either way, which is the same defect the user-facing sign-out
		// controls had: local state is cleared regardless, so an unfinished
		// sign-out is invisible while an already-issued token stays live.
		//
		// It does not take signOutAndLeave's navigation. The outcome here is
		// owned by the banner that called this and reports a thrown message as a
		// toast; a redirect would race that, and the operator's next step is the
		// same in both branches. What the shared journey decides — WHERE an
		// incomplete sign-out goes — has no second destination to choose from on
		// this path, so what is shared is the fact, not the route.
		const signedOut = await logout();
		if (!signedOut.complete) {
			throw new Error(
				"Your impersonation session was ended, but signing you out of this browser was not confirmed — close this tab and sign in again.",
			);
		}
		if (outcome.status === "unavailable") {
			throw new Error(
				"Your impersonation session was ended, but your admin session could not be restored — please sign in again.",
			);
		}
	}, [logout, setTokens]);

	// Lands this tab signed out, at the sign-in page, because the session is
	// over without the person asking: local credentials are torn down rather
	// than left behind a page that answers a bare `HTTP 401`.
	const landSignedOut = useCallback(() => {
		clearRefreshToken();
		setConnectToken(null);
		if (typeof document !== "undefined") {
			document.cookie = "codefly_session=; path=/; SameSite=Lax; Max-Age=0";
		}
		setState({
			user: null,
			accessToken: null,
			impersonation: { isImpersonating: false },
			narrowedSessionEnd: null,
			isLoading: false,
			isAuthenticated: false,
		});
		if (typeof window !== "undefined") {
			const target = expiredSessionLoginTarget(window.location);
			if (target) window.location.replace(target);
		}
	}, []);

	// The installed narrowed session `bearer` is over (the host refused it, or
	// the end the host stated has passed): said by name, never renewed, and not
	// booted into again. The person's own session is not installed for them.
	const sayNarrowedEnded = useCallback((bearer: string) => {
		if (bearer !== getConnectToken()) return;
		const as = narrowedAsRef.current;
		endedRef.current.add(bearer);
		// A lapsed bearer is not booted into again; what it acted as is kept
		// so a reload still says, by name, that it ended.
		keepNarrowedSession({ as });
		setState((s) =>
			s.narrowedSessionEnd
				? s
				: { ...s, narrowedSessionEnd: { reason: "expired", as } },
		);
	}, []);

	// The 401 handler below must know whether the session it is repairing is an
	// impersonated one. A ref keeps that current without re-registering the
	// handler on every token change.
	const impersonatingRef = useRef(false);
	useEffect(() => {
		impersonatingRef.current = state.impersonation.isImpersonating;
	}, [state.impersonation.isImpersonating]);

	useEffect(() => {
		// Always attempt a refresh on load: the refresh token lives in an httpOnly
		// cookie the browser sends automatically (credentials: "include").
		//
		// EXACTLY ONE exchange. The refresh token is single-use and rotates on the
		// server the moment the exchange is accepted, so the cookie must never be
		// presented twice: `/v1/auth/refresh` is reached through a Next same-origin
		// rewrite, so a cold-start failure (the gateway proxy is up, the backend is
		// still warming) comes back as a same-origin 5xx *response* — not a network
		// throw — carrying the cookie the browser already sent. Retrying on that
		// re-presents the just-rotated single-use token; to the backend that is
		// refresh-token reuse, and under the strict OWASP rotation policy it revokes
		// the entire session family across every device. A warm-up hiccup would then
		// forcibly log the user out everywhere — far worse than the spurious single
		// re-login the old retry loop was trying to avoid. So we exchange once and
		// classify the single outcome:
		//   ok          → adopt the new tokens.
		//   expired     → the backend authoritatively rejected the session
		//                 (401/403); tear down and land unauthenticated.
		//   unavailable → transient (5xx / network / cold start); the httpOnly
		//                 cookie is untouched and still valid, so DO NOT clear it —
		//                 just stop loading. A later mid-session call, or a manual
		//                 reload once the backend is warm, refreshes cleanly.
		//
		// exchangeRefreshCookie coalesces this onto a single in-flight rotation
		// (`inflightExchange`), so StrictMode's double-invoked effect, any fast
		// remount, and a bootstrap-vs-interceptor race all present the cookie once,
		// not twice (which would itself trip reuse detection). The `cancelled` flag
		// only suppresses this effect's state writes after unmount — it does not
		// cancel the shared exchange, which a still-mounted caller may be awaiting.
		let cancelled = false;
		if (!restoresSessionAtBoot(window.location.pathname)) {
			// Nothing is restored, so nothing is loading: the page says what it
			// does next. What this tab kept is left for the sign-out to forget.
			void Promise.resolve().then(() => {
				if (!cancelled) setState((s) => ({ ...s, isLoading: false }));
			});
			return () => {
				cancelled = true;
			};
		}
		// The narrowed session this tab has open, if any, comes first: while its
		// bearer is live it is what the person chose to act as, and the refresh
		// cookie — their own session — is NOT exchanged, which would widen them
		// back to everything they hold without their asking. Stopping (exitRoleView)
		// is the way back, as it was before the reload.
		const kept = readKeptNarrowedSession();
		if (kept.live) {
			const { bearer, as, since } = kept.live;
			// Its age carries across the reload on this tab's own clock; one kept
			// with no install time is not renewed, and lapses.
			installedRef.current =
				since === undefined
					? null
					: {
							bearer,
							at: performance.now() - Math.max(0, Date.now() - since),
							since,
						};
			// Marked before it is installed, as enterRoleView does, so no request
			// can be sent with it while the store does not yet know it is narrowed.
			markNarrowed(bearer);
			void Promise.resolve().then(() => {
				if (cancelled) return;
				narrowedAsRef.current = as;
				applyAccessToken(bearer);
			});
			return () => {
				cancelled = true;
			};
		}
		// One that lapsed ended with this boot: the person is told, by name,
		// rather than finding the bar gone and themselves acting with all of their
		// own access.
		const interrupted = kept.lapsed ?? null;
		forgetNarrowedSession();
		void exchangeRefreshCookie().then((outcome) => {
			if (cancelled) return;
			if (outcome.status === "ok") {
				setTokens(outcome.accessToken, outcome.refreshToken);
				if (interrupted) {
					setState((s) => ({
						...s,
						narrowedSessionEnd: { reason: "reloaded", as: interrupted },
					}));
				}
				return;
			}
			if (outcome.status === "expired") {
				clearRefreshToken();
			}
			// expired → cleared above; unavailable → keep the still-valid cookie.
			// Either way, boot is done: drop the loading state.
			setState((s) => ({ ...s, isLoading: false }));
		});
		return () => {
			cancelled = true;
		};
	}, [setTokens, applyAccessToken]);

	useEffect(() => {
		// Mid-session recovery: the Connect transport (and the solutions'
		// `authedFetch`) call this when a request hits 401 — the short-lived
		// access token expired (or was revoked) while the page stayed open. This
		// single handler is where every dead-session 401 converges.
		//
		// A request sent with a NARROWED bearer (a role view or a team cast)
		// never reaches this handler: the token store answers it null from the
		// bearer the request carried, and reports the refusal below. Deciding it
		// here from a flag was the defect: the first repair cleared the flag, and
		// the next 401 from the same narrowed bearer was replayed as the person.
		//
		// The refusal ends the session only when the host refuses the bearer
		// itself. A 401 from a module the session reached (a page's own check,
		// its binding's) is that module's answer to that call: the request
		// fails with it and the session stays as the person chose it.
		const probing = new Map<string, Promise<boolean>>();
		setNarrowedRequestRefusedHandler((bearer) => {
			// A late 401 from a narrowed session the person already left says
			// nothing about the session they are in now.
			if (bearer !== getConnectToken()) return;
			let refused = probing.get(bearer);
			if (!refused) {
				refused = hostRefusesBearer(bearer).finally(() =>
					probing.delete(bearer),
				);
				probing.set(bearer, refused);
			}
			void refused.then((ended) => {
				if (ended) sayNarrowedEnded(bearer);
			});
		});
		setRefreshHandler(async () => {
			const wasImpersonating = impersonatingRef.current;
			const outcome = await exchangeRefreshCookie();
			if (outcome.status === "ok") {
				// A routine refresh of the SAME session is not a change of what
				// the session is: the last confirmed answer carries to the new
				// token until its own read lands (and is replaced, or marked
				// failed, by it). Impersonation ending, a cast or a role view
				// are identity changes and are never carried.
				if (!wasImpersonating) {
					const next = outcome.accessToken;
					setRead((prev) =>
						prev.failed || prev.castTeamId || prev.roleView.length
							? prev
							: // Its end is not carried: the host states it for the new
								// token, and one already past would end what it just opened.
								{ ...prev, token: next, expiresAt: 0 },
					);
				}
				setTokens(outcome.accessToken, outcome.refreshToken);
				// An impersonation token carries no refresh half of its own, so
				// this cookie is the admin's and the session just restored is the
				// admin's too. The request that triggered the refresh was issued
				// as the target; replaying it with the token we just installed
				// would execute it with the admin's authority — including the
				// platform grants impersonation deliberately withholds — and audit
				// it as an ordinary, un-impersonated action. Fail that one request
				// instead; the operator is now back in their own session.
				if (wasImpersonating) return null;
				return outcome.accessToken;
			}
			if (outcome.status === "unavailable") {
				// Transient failure (gateway 5xx, network). The httpOnly refresh
				// cookie is untouched, so the session is almost certainly still
				// valid — fail only this one request and leave the user where they
				// are; a later call can refresh successfully. Tearing down state or
				// redirecting here would log the user out over a hiccup.
				return null;
			}
			// status === "expired": the backend actively rejected the session
			// (revoked/expired). Tear down local credentials and bounce to login
			// rather than leave a broken page showing a bare `HTTP 401`.
			landSignedOut();
			return null;
		});
		return () => {
			setRefreshHandler(null);
			setNarrowedRequestRefusedHandler(null);
		};
	}, [setTokens, landSignedOut, sayNarrowedEnded]);

	// One read of the host's answer per installed token (see `hostSession` on
	// the context). Held by this provider, so it goes when the provider does.
	const hostSessionRead = useRef<{
		token: string | null;
		answer: Promise<Session>;
		settled: boolean;
	} | null>(null);
	const hostSession = useCallback((again = false): Promise<Session> => {
		const token = getConnectToken();
		const held = hostSessionRead.current;
		if (held?.token === token && !(again && held.settled)) return held.answer;
		const read = { token, settled: false, answer: sessionClient.current({}) };
		hostSessionRead.current = read;
		read.answer.then(
			() => {
				read.settled = true;
			},
			() => {
				if (hostSessionRead.current === read) hostSessionRead.current = null;
			},
		);
		return read.answer;
	}, []);

	// What the host says this session is, keyed by the token it was read for
	// so a token swap never shows the previous token's answer. Until the read
	// for THIS token succeeds the session is unconfirmed, never the token's
	// roles: the host refuses by name whatever is offered, but the chrome must
	// not claim what it could not confirm.
	useEffect(() => {
		const token = state.accessToken;
		if (!token) return;
		let current = true;
		hostSession()
			.then(
				(s) =>
					current &&
					setRead({
						token,
						castTeamId: s.castTeamId,
						roleView: s.roleView,
						expiresAt: Number(s.expiresAtUnix ?? 0),
					}),
			)
			.catch(() => current && setRead({ token, failed: true }));
		return () => {
			current = false;
		};
	}, [state.accessToken, hostSession]);
	const answered = read.token === state.accessToken ? read : null;
	const sessionRead: AuthContextType["sessionRead"] = !state.accessToken
		? "confirmed"
		: !answered
			? "reading"
			: answered.failed
				? "failed"
				: "confirmed";
	const castTeamId = answered && !answered.failed ? answered.castTeamId : "";
	const roleView = answered && !answered.failed ? answered.roleView : NO_VIEW;

	// A bearer is held no longer than the end the host stated for its session
	// (`expires_at_unix`); a host that states none (0) changes nothing here.
	//   - A narrowed session past its end is over, and is said so by name as
	//     when the host refuses its bearer: the person's own session is not
	//     installed for them. Its end is kept beside the bearer this tab keeps,
	//     so a reload does not boot into it past that either.
	//   - The person's own session past its end is asked of the host again,
	//     through the one refresh every lapsed token takes: the host opens the
	//     session that continues it, or refuses and the tab lands signed out.
	//     If the host could not be asked, the bearer is still not kept.
	const expiresAt = answered && !answered.failed ? answered.expiresAt : 0;
	useEffect(() => {
		const token = state.accessToken;
		if (!token || !expiresAt) return;
		if (isNarrowed(token)) {
			const kept = readKeptNarrowedSession().live;
			if (kept?.bearer === token && kept.expiresAt !== expiresAt)
				keepNarrowedSession({ ...kept, expiresAt });
			return atSessionEnd(expiresAt, () => sayNarrowedEnded(token));
		}
		return atSessionEnd(expiresAt, () => {
			if (getConnectToken() !== token) return;
			void refreshConnectToken(token).then(() => {
				if (getConnectToken() === token) landSignedOut();
			});
		});
	}, [state.accessToken, expiresAt, sayNarrowedEnded, landSignedOut]);

	// A narrowed session the host confirmed, and that has not ended, is opened
	// again while the person uses it (narrowed-renewal); an idle one lapses.
	const reopen =
		state.accessToken &&
		isNarrowed(state.accessToken) &&
		!state.narrowedSessionEnd &&
		answered &&
		!answered.failed
			? reopenOf(answered)
			: null;
	const reopenKey = reopen ? JSON.stringify(reopen) : "";
	// Capture input as soon as the confirmed session is visible.
	useLayoutEffect(() => {
		const bearer = state.accessToken;
		const installed = installedRef.current;
		if (!bearer || !reopenKey || installed?.bearer !== bearer) return;
		const what = JSON.parse(reopenKey) as Reopen;
		return renewWhileActive(bearer, installed, input, (live) =>
			renewNarrowed(bearer, what, live),
		);
	}, [state.accessToken, reopenKey, renewNarrowed, input]);
	const rolesHidden =
		!!state.accessToken && (sessionRead !== "confirmed" || !!castTeamId);

	const authority = sessionAuthority(
		state,
		state.accessToken && isNarrowed(state.accessToken)
			? state.accessToken
			: castTeamId || roleView.length
				? JSON.stringify([castTeamId, roleView])
				: "",
	);

	const value = useMemo<AuthContextType>(
		() => ({
			...state,
			authority,
			sessionRead,
			hostSession,
			castTeamId,
			roleView,
			...(rolesHidden ? { platformRole: undefined, orgRole: undefined } : {}),
			login,
			loginWithHeaderInjected,
			signInWith,
			completeOAuth,
			completeMFA,
			completeMFAWithPasskey,
			cancelMFA,
			logout,
			switchOrganization,
			enterImpersonation,
			exitImpersonation,
			enterRoleView,
			exitRoleView,
			dismissNarrowedSessionEnd,
			getToken,
		}),
		[
			state,
			authority,
			sessionRead,
			hostSession,
			castTeamId,
			roleView,
			rolesHidden,
			login,
			loginWithHeaderInjected,
			signInWith,
			completeOAuth,
			completeMFA,
			completeMFAWithPasskey,
			cancelMFA,
			logout,
			switchOrganization,
			enterImpersonation,
			exitImpersonation,
			enterRoleView,
			exitRoleView,
			dismissNarrowedSessionEnd,
			getToken,
		],
	);

	return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextType {
	const ctx = useContext(AuthContext);
	if (!ctx) throw new Error("useAuth must be used within AuthProvider");
	return ctx;
}
