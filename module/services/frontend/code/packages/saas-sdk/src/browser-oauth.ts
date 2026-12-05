import { create, toJsonString } from "@bufbuild/protobuf";
import {
  BrowserOAuthAuthorizationSchema,
  type BrowserOAuthAuthorization,
} from "../generated/typescript/src/gen/saas/accounts/v1/oauth_browser_pb.js";

export type OAuthAuthorizationRequest = Omit<BrowserOAuthAuthorization, "$typeName" | "$unknown" | "consentGranted">;

/**
 * What accounts answers a validate call with.
 *
 * This is a DECODED value, never a cast one.
 *
 * The host serialises OAuth-style snake_case (`requires_consent`,
 * `client_name`) and this interface is camelCase, so the two spellings are not
 * the same string. A cast asserts a shape rather than checking it: it compiles,
 * type-checks, and produces `undefined` for every field — and an undefined
 * `requiresConsent` is falsy, indistinguishable from a host that said no
 * approval was required. The invariant is that a response this cannot decode is
 * refused rather than interpreted; `parseOAuthResolution` is where that is
 * enforced.
 *
 * A unit test on either side of this seam cannot establish the agreement,
 * because each side's test fixes the shape that side expects. The seam is held
 * by tests spelled against the other side's own serialisation.
 */
export interface OAuthAuthorizationResolution {
	/** Untrusted presentation, from the client's own document. */
	clientName: string;
	/**
	 * The origin the host VERIFIED — derived from the client_id URL it fetched
	 * the document from, never from anything the document claims. Always shown.
	 */
	clientOrigin: string;
	clientSource: "registry" | "metadata_document";
	resource?: string;
	resourceName?: string;
	scope: string;
	requiresConsent: boolean;
	/** The authorization server's own issuer, for the RFC 9207 `iss` echo. */
	issuer: string;
}

/** What accounts answers a refusal with. */
export interface OAuthAuthorizationRefusal {
	error: string;
	errorDescription?: string;
	/**
	 * Whether the redirect URI was validated before the refusal, and so whether
	 * the error may be delivered to it. Sending a person to an unvalidated
	 * redirect URI is how an authorization endpoint becomes an open redirector,
	 * so this flag — not the presence of a redirect_uri parameter — is what
	 * decides.
	 */
	redirectable: boolean;
	/** Echoed on the error redirect (RFC 9207), when the host could name it. */
	issuer?: string;
}

function asString(value: unknown): string {
	return typeof value === "string" ? value : "";
}

/**
 * Decodes a validate response. Returns null for anything that is not a
 * well-formed resolution, so a caller FAILS CLOSED rather than reading a
 * missing `requires_consent` as "no consent needed".
 */
export function parseOAuthResolution(
	body: unknown,
): OAuthAuthorizationResolution | null {
	if (typeof body !== "object" || body === null) return null;
	const wire = body as Record<string, unknown>;
	// requires_consent decides whether a person is asked before a credential is
	// issued, so it must be present and boolean. Absent or any other type is a
	// response this code does not understand, and the safe reading of a response
	// it does not understand is "do not issue anything".
	if (typeof wire.requires_consent !== "boolean") return null;
	const source = asString(wire.client_source);
	if (source !== "registry" && source !== "metadata_document") return null;
	const clientOrigin = asString(wire.client_origin);
	if (clientOrigin === "") return null;
	return {
		clientName: asString(wire.client_name),
		clientOrigin,
		clientSource: source,
		resource: asString(wire.resource) || undefined,
		resourceName: asString(wire.resource_name) || undefined,
		scope: asString(wire.scope),
		requiresConsent: wire.requires_consent,
		issuer: asString(wire.issuer),
	};
}

/** Decodes an RFC 6749 §5.2 error object. */
export function parseOAuthRefusal(
	body: unknown,
): OAuthAuthorizationRefusal | null {
	if (typeof body !== "object" || body === null) return null;
	const wire = body as Record<string, unknown>;
	if (typeof wire.error !== "string" || wire.error === "") return null;
	return {
		error: wire.error,
		errorDescription: asString(wire.error_description) || undefined,
		redirectable: wire.redirectable === true,
		issuer: asString(wire.issuer) || undefined,
	};
}

/**
 * True when a body is a decodable OAuth error object. Kept as a predicate for
 * call sites that only need to branch; anything reading its FIELDS must use
 * parseOAuthRefusal, so a mistyped field cannot read as absent.
 */
export function isOAuthRefusal(value: unknown): boolean {
	return parseOAuthRefusal(value) !== null;
}

/** What accounts answers a grant call with. */
export interface OAuthAuthorizationGrant {
	code: string;
	issuer: string;
}

export function parseOAuthGrant(body: unknown): OAuthAuthorizationGrant | null {
	if (typeof body !== "object" || body === null) return null;
	const wire = body as Record<string, unknown>;
	const code = asString(wire.code);
	if (code === "") return null;
	return { code, issuer: asString(wire.issuer) };
}


type OAuthOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; status: number; refusal: OAuthAuthorizationRefusal | null };

interface TrustedGateway {
  base: string;
  headers: Headers;
}

function authorizationBody(request: OAuthAuthorizationRequest, consentGranted = false): string {
  return toJsonString(BrowserOAuthAuthorizationSchema,
    create(BrowserOAuthAuthorizationSchema, { ...request, consentGranted }),
    { useProtoFieldName: true, alwaysEmitImplicit: true });
}

async function oauthOutcome<T>(response: Response, decode: (body: unknown) => T | null): Promise<OAuthOutcome<T>> {
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) return { ok: false, status: response.status, refusal: parseOAuthRefusal(body) };
  const value = decode(body);
  if (value === null) return { ok: false, status: 503, refusal: null };
  return { ok: true, value };
}

/** Resolve the client, redirect, requested scope and resource before sign-in. */
export async function validateOAuthAuthorization(request: OAuthAuthorizationRequest, gateway?: TrustedGateway): Promise<OAuthOutcome<OAuthAuthorizationResolution>> {
  const response = await fetch((gateway?.base ?? "") + "/v1/oauth2/authorize/validate", {
    method: "POST",
    headers: gateway?.headers ?? { "Content-Type": "application/json" },
    body: authorizationBody(request),
    ...(gateway ? { cache: "no-store" as const, redirect: "manual" as const } : {}),
  });
  return oauthOutcome(response, parseOAuthResolution);
}

/** Grant the code through the browser's own origin using the complete resolved request. */
export async function grantOAuthAuthorization(request: OAuthAuthorizationRequest, accessToken: string | null, consentGranted: boolean): Promise<OAuthOutcome<OAuthAuthorizationGrant>> {
  const response = await fetch("/v1/oauth2/authorize/grant", {
    method: "POST", credentials: "include",
    headers: { "Content-Type": "application/json", ...(accessToken ? { Authorization: "Bearer " + accessToken } : {}) },
    body: authorizationBody(request, consentGranted),
  });
  return oauthOutcome(response, parseOAuthGrant);
}
