package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	grpcstatus "google.golang.org/grpc/status"

	apigen "auth-gateway/external/saas-starter/accounts"
)

// accessClaims mirrors the shape minted by pkg/auth/ed25519.
// Field names use short JSON keys matching the backend minter.
type accessClaims struct {
	jwt.RegisteredClaims
	OrgID                string              `json:"org,omitempty"`
	OrgRole              string              `json:"or,omitempty"`
	PlatformRole         string              `json:"pr,omitempty"`
	ScopedRoles          map[string][]string `json:"sr,omitempty"`
	ScopedRolesTruncated bool                `json:"srt,omitempty"`
	SessionID            string              `json:"sid"`
	// FamilyID is the refresh family, stable across the rotation that changes
	// `sid`. A sign-out revokes it, so it is what matches an access token minted
	// before the last refresh.
	FamilyID              string           `json:"fid"`
	ActingAsUserID        string           `json:"acting,omitempty"`
	MFASatisfied          bool             `json:"mfa,omitempty"`
	AuthenticationMethods []string         `json:"amr,omitempty"`
	AuthenticationTime    *jwt.NumericDate `json:"auth_time,omitempty"`
	AssuranceLevel        string           `json:"acr,omitempty"`
	MFAVerifiedAt         *jwt.NumericDate `json:"mfa_at,omitempty"`
	Act                   *actorClaim      `json:"act,omitempty"`
	// AuthorizedParty is the registered client the token was issued to (OIDC
	// `azp`). Absent on the host's own web sessions, which belong to no client.
	AuthorizedParty string `json:"azp,omitempty"`
}

// actorClaim is the RFC 8693 `act` on-behalf-of chain (see pkg/auth Actor). The
// ext_authz check re-emits it verbatim as the x-act header so a downstream service that
// authorizes from forwarded headers still sees who is acting for the user.
type actorClaim struct {
	Subject string      `json:"sub"`
	Act     *actorClaim `json:"act,omitempty"`
}

// ExtAuthz implements Envoy ext_authz with two auth paths:
//
//  1. Our own Ed25519-signed access token -> local crypto verify, no network.
//  2. API key (cfly_sk_ prefix) -> backend RPC.
//
// Auth requirements (public/required/mfa_pending) are determined by the
// gateway from the route config — the ext_authz check no longer maintains its own
// public-path allowlist.
//
// On success, the ext_authz check forwards canonical internal identity headers
// (accounts reads none of them: it verifies the forwarded bearer itself):
//
//	x-user-id, x-org-id, x-org-role, x-platform-role, x-session-id,
//	x-scoped-roles (JSON scope->roles, only when the caller has scoped grants),
//	x-acting-as-user-id (only during impersonation)
//
// Provider-specific values (WorkOS sub, WorkOS org id, tokens) NEVER leave
// the ext_authz check — downstream services see only canonical UUIDs.
type ExtAuthz struct {
	apiKey apigen.APIKeyServiceClient
	// backendConn is the internal-listener connection used for accounts RPCs
	// that have no vendored client stub, invoked by full method name.
	backendConn *grpc.ClientConn
	// keys resolves the Ed25519 verification key for a presented token by its
	// `kid`, so tokens signed by either half of an overlapping key pair verify
	// without restarting the gateway. Nil means verification is unconfigured
	// and every JWT is refused 503.
	keys accessKeys
	// issuer is the `iss` accounts mints today. acceptedIssuers is that value
	// plus any still accepted for a migration window, which is how the move from
	// the pre-metadata literal to the host's own URL does not refuse every token
	// already in flight at the moment of deploy.
	issuer          string
	acceptedIssuers []string
	audience        string
	// publicBase is this host's configured public origin, resolved ONCE at
	// construction like issuer and acceptedIssuers above.
	//
	// Not read per request. workspaceEnv falls back to os.Getenv when the SDK
	// read fails, so a deployment that supplies APP_BASE_URL through the
	// `application` configuration group and not as a process variable would, on
	// a transient read failure, see "" for one request — and with exact
	// identifier comparison that refuses every resource-bound token for exactly
	// that request, with nothing logged and no state changed. Configuration
	// cannot change after process start, so reading it once is both correct and
	// the pattern this struct already follows.
	publicBase    string
	internalToken string
	// previousInternalToken stays accepted alongside internalToken during an
	// overlapping rotation window. Outbound calls always present the current
	// internalToken; only inbound checks honour the previous one.
	previousInternalToken string
	// gatewayToken is what Gateway.proxyTo stamps on accounts routes, read from
	// the gateway-trust group that only accounts and this service declare. It
	// vouches for what only this gateway knows (the public origin, the
	// installation it admitted a resource-bound token under, the workload that
	// presented a module mint) and for no identity: accounts verifies the
	// caller's own bearer. The gateway sends only the current value: accounts,
	// which verifies it, holds the previous one while a rotation rolls this
	// service.
	gatewayToken string
	// revoker enforces access-token revocation at the perimeter, so a revoked
	// token is refused before it reaches any upstream. Accounts runs its own
	// VerifyAccess revocation check on the bearer as well; the other upstreams
	// have only this one. Always non-nil.
	revoker revoker
	// revocationFailOpen selects the behaviour when the revocation store errors:
	// false (default) denies (fail-closed), true admits (fail-open).
	revocationFailOpen bool
}

// acceptsInternalToken reports whether candidate is the current or a
// still-valid previous internal credential, compared without a timing signal.
// An unset (empty) credential never matches.
func (s *ExtAuthz) acceptsInternalToken(candidate string) bool {
	if candidate == "" {
		return false
	}
	return constantTimeMatch(candidate, s.internalToken) ||
		constantTimeMatch(candidate, s.previousInternalToken)
}

func constantTimeMatch(candidate, expected string) bool {
	if expected == "" || len(candidate) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

// NewExtAuthz constructs an ExtAuthz. keys resolves the Ed25519 public keys the
// backend minter signs access tokens with; issuer/audience must match the
// backend minter config.
func NewExtAuthz(backendConn *grpc.ClientConn, keys accessKeys) *ExtAuthz {
	return &ExtAuthz{
		apiKey:      apigen.NewAPIKeyServiceClient(backendConn),
		backendConn: backendConn,
		keys:        keys,
		// RFC 8414 §2 requires the authorization server's issuer to be an https
		// URL, and accounts mints the configured public base URL when it has one
		// (accounts work.go configuredTokenIssuer). This verifier must accept the
		// same value, and the pre-metadata literal alongside it while tokens
		// minted under the literal are still unexpired.
		issuer:                gatewayTokenIssuer(),
		acceptedIssuers:       gatewayAcceptedIssuers(),
		publicBase:            publicBaseURL(),
		audience:              "saas-starter",
		internalToken:         workspaceEnv("internal-auth", "CODEFLY_INTERNAL_TOKEN"),
		previousInternalToken: workspaceEnv("internal-auth", "CODEFLY_INTERNAL_TOKEN_PREVIOUS"),
		gatewayToken:          workspaceEnv("gateway-trust", "CODEFLY_GATEWAY_TOKEN"),
		revoker:               noopRevoker{},
		revocationFailOpen:    revocationFailsOpen(),
	}
}

// SetRevoker wires the access-token revocation list consulted by checkJWT.
// main wires the Redis-backed revoker once the cache connection is resolved;
// left unset the ext_authz check uses noopRevoker (revocation disabled, dev parity).
func (s *ExtAuthz) SetRevoker(r revoker) {
	if r != nil {
		s.revoker = r
	}
}

// Check is the Envoy ext_authz hot path.
// The gateway calls this after route matching. The ext_authz check validates
// credentials and returns identity headers on success.
func (s *ExtAuthz) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	headers := httpReq.GetHeaders()

	// Try Bearer token.
	if auth := headers["authorization"]; auth != "" {
		token := strings.TrimPrefix(auth, "Bearer ")
		if token != auth {
			if strings.HasPrefix(token, "cfly_sk_") {
				// A tool endpoint is an OAuth protected resource, and an API key
				// cannot be bound to one: it carries no audience at all, so there
				// is no resource for it to name and nothing for the confinement
				// below to judge. Refused HERE, because this branch RETURNS — the
				// resource rules live in checkJWT, so a key reached a tool path
				// by never being asked the question.
				//
				// Answered like every other refusal at this endpoint: 401 with
				// the challenge, so a client re-authorizes for the resource
				// rather than reading "forbidden" and stopping.
				if isSolutionToolRequestPath(httpReq.GetPath()) {
					recordJWTRejection(ctx, jwtRejectionGenericAudience)
					return unauthenticated("this endpoint requires a token issued for its own " +
						"resource; an API key names no resource. Authorize for this " +
						"resource and retry"), nil
				}
				return s.checkAPIKey(ctx, token)
			}
			return s.checkJWT(ctx, token, httpReq.GetPath())
		}
	}

	// No credential this perimeter accepts. It verifies a bearer — this host's
	// own access token, or an API key — and nothing else; a session cookie is
	// the frontend's way of holding a session for its own pages, never a
	// credential presented here, so a caller that sent one is told that rather
	// than being left to read "authentication required" while holding what
	// looks to them like a credential.
	//
	// Stated only when a cookie was actually sent, so the ordinary
	// no-credential answer is unchanged for every caller that sent nothing.
	if headers["cookie"] != "" {
		return unauthenticated("a session cookie is not a credential at this surface; " +
			"present an access token as `Authorization: Bearer`"), nil
	}
	return unauthenticated("authentication required"), nil
}

// logoutPaths are the gateway routes that trigger accounts-side token
// revocation (REST and both Connect spellings, from the generated route
// catalogs). checkJWT drops its cached revocation answer for the presented
// jti on these paths — the logout request itself must not shield an
// immediate replay of the token it revokes behind a fresh cache entry.
var logoutPaths = map[string]bool{
	"/v1/auth/logout":                      true,
	"/saas.accounts.v1.AuthService/Logout": true,
	"/customers.AuthService/Logout":        true,
}

// tokenClockSkewLeeway is the exp/nbf tolerance for access-token validation.
// It MUST match accounts' Config.ClockSkew (60s) so a token accepted on the
// direct accounts path is accepted on this gateway path and vice versa — a
// smaller value here would spuriously 401 clock-skewed tokens near expiry.
// accounts writes revocation markers with TTL = remaining-lifetime + this
// leeway (ed25519/minter.go), so a revoked token cannot slip through the
// post-exp acceptance window this leeway opens.
//
// NB: this is a time.Duration; the bare literal 60 would be 60 nanoseconds.
const tokenClockSkewLeeway = 60 * time.Second

// checkJWT runs full alg-locked Ed25519 validation plus iss/aud/exp, consults
// the revocation list, then projects the claims onto forwarded headers.
func (s *ExtAuthz) checkJWT(ctx context.Context, tokenString, path string) (*authv3.CheckResponse, error) {
	if s.keys == nil {
		recordJWTRejection(ctx, jwtRejectionKeysUnavailable)
		return unavailable(ctx, nil, "JWT validation not configured"), nil
	}

	claims := &accessClaims{}
	// The issuer is checked after the parse rather than by jwt.WithIssuer, which
	// takes a single value: a deployment mid-migration accepts two. Dropping the
	// option without replacing the check would accept ANY issuer, so the
	// explicit comparison below is the whole of it and runs before any claim is
	// projected onto a header.
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithAudience(s.audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(tokenClockSkewLeeway),
	)
	// keyErr is captured rather than read back off the parse error: an
	// unreachable key set is an availability failure that must answer 503,
	// while everything else the parser rejects is a bad credential and must
	// answer 401. Only this closure can tell the two apart.
	var keyErr error
	token, err := parser.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "EdDSA" {
			return nil, fmt.Errorf("alg forbidden: %s", t.Method.Alg())
		}
		keyID, _ := t.Header["kid"].(string)
		key, err := s.keys.keyFor(ctx, keyID)
		if err != nil {
			keyErr = err
			return nil, err
		}
		return key, nil
	})
	switch {
	case errors.Is(keyErr, errNoVerificationKeys):
		recordJWTRejection(ctx, jwtRejectionKeysUnavailable)
		return unavailable(ctx, keyErr, "JWT validation not configured"), nil
	case errors.Is(keyErr, errUnknownKeyID):
		recordJWTRejection(ctx, jwtRejectionUnknownKeyID)
		return unauthenticated("invalid or expired token"), nil
	case errors.Is(keyErr, errAmbiguousKeyID):
		recordJWTRejection(ctx, jwtRejectionAmbiguousKeyID)
		return unauthenticated("invalid or expired token"), nil
	case err != nil || !token.Valid:
		recordJWTRejection(ctx, jwtRejectionInvalidToken)
		return unauthenticated("invalid or expired token"), nil
	}
	if !s.acceptsIssuer(claims.Issuer) {
		recordJWTRejection(ctx, jwtRejectionInvalidToken)
		return unauthenticated("invalid or expired token"), nil
	}

	// Revocation is checked AFTER signature/claim validation so a forged or
	// expired token never reaches the store. Accounts checks revocation again
	// when it verifies the bearer; every other upstream relies on this check.
	if claims.ID != "" {
		revoked, err := s.revoker.Revoked(ctx, claims.ID)
		switch {
		case err != nil && !s.revocationFailOpen:
			// Store unreachable in strict mode: deny rather than admit a
			// possibly-revoked token. Recently-seen tokens are still served
			// from the local cache, so this only bites on cache misses during
			// a Redis outage.
			log.Printf("revocation check failed, denying (fail-closed): %v", err)
			recordJWTRejection(ctx, jwtRejectionRevocationUnavailable)
			return unavailable(ctx, err, "revocation check unavailable"), nil
		case err != nil:
			log.Printf("revocation check failed, admitting (fail-open): %v", err)
		case revoked:
			recordJWTRejection(ctx, jwtRejectionRevoked)
			return unauthenticated("token revoked"), nil
		}
		// Forget AFTER the check: the check above may have (re)cached
		// "not revoked" for this jti, and on a logout route that entry
		// would outlive the revocation accounts performs next.
		if pathOnly, _, _ := strings.Cut(path, "?"); logoutPaths[pathOnly] {
			s.revoker.Forget(claims.ID)
		}
	}

	// Session- and family-scoped revocation. One marker invalidates every access
	// token it covers, which is what the paths needing it have in common: the
	// admin never held the victim's token (session-kill), and the token predates
	// the last refresh (sign-out). Same fail-closed stance as the jti check.
	//
	// BOTH keys, because `sid` changes on every refresh and the family does not.
	// Checking the session alone let an access token minted before the last
	// refresh outlive the sign-out that revoked its family. accounts stamps the
	// family on every access token in the chain and writes the same marker on
	// logout; the two sides are held together by TestAccessClaimsMatchTheGateway.
	for _, revocationKey := range []string{claims.SessionID, claims.FamilyID} {
		if revocationKey == "" {
			continue
		}
		revoked, err := s.revoker.RevokedSession(ctx, revocationKey)
		switch {
		case err != nil && !s.revocationFailOpen:
			log.Printf("session revocation check failed, denying (fail-closed): %v", err)
			recordJWTRejection(ctx, jwtRejectionRevocationUnavailable)
			return unavailable(ctx, err, "revocation check unavailable"), nil
		case err != nil:
			log.Printf("session revocation check failed, admitting (fail-open): %v", err)
		case revoked:
			recordJWTRejection(ctx, jwtRejectionSessionRevoked)
			return unauthenticated("session revoked"), nil
		}
	}

	// RFC 8707 resource binding, with the tool endpoint held to a stricter rule
	// than the rest of a solution's surface.
	//
	// Every refusal here answers 401 rather than 403: RFC 6750 §3.1 classes a
	// token that is not valid for this resource as `invalid_token`, and an MCP
	// client answers a 401 by re-reading the challenge and authorizing for the
	// right resource. A 403 would read as "you may not", which is not what
	// happened — and would leave the client with nothing to do.
	binding, resource := classifyResourceAudience(claims.Audience, s.audience)
	if binding == resourceInvalid {
		// Refused on EVERY path, not only a solution's.
		//
		// An audience set this cannot read as one resource is not a credential
		// whose scope is known, and the earlier shape — collapsing it to an
		// empty string — made it indistinguishable from a token bound to
		// nothing, which is the one classification that is admitted most
		// widely. No issuance path produces this; a token carrying it did not
		// come from this host's authorization endpoint.
		recordJWTRejection(ctx, jwtRejectionInvalidAudience)
		return unauthenticated("the token's audience does not name a single valid resource"), nil
	}
	// CONFINEMENT, decided on every path and not only a solution's.
	//
	// A resource-bound token names two audiences: the resource, and this host.
	// The host audience is there so the token VERIFIES — the minter's own
	// VerifyAccess and this parser both check it, and a token lacking it would be
	// refused by its issuer (see the minter's two-audience comment). It is a
	// parser requirement, and it was being read as an authorization one: the
	// confinement below ran only under a solution path, so a resource token was
	// admitted, as a full session, at this host's own API, at another declared
	// module's routes, and at the Work Context surface that mints further
	// capabilities.
	//
	// That is the escape this is here to close. The party holding such a token is
	// a third-party MCP client and, once forwarded, the solution runtime it
	// dialled; a credential delivered to one resource must not act as the person
	// anywhere else. The runtime's own calls to this host are made with the
	// module credential it was provisioned (`/modules/_work-context` takes the
	// internal token and the module secret, never a person's bearer), so nothing
	// legitimate needs a resource token off its own solution's paths.
	if binding == resourceBound && s.publicBase == "" {
		// No configured public address, so this process cannot say what ANY
		// resource identifier is and cannot compare one. It refuses the token
		// either way — a bound token is not admitted on a guess — but it says
		// which of the two it is, because an operator fixes the configuration and
		// a client re-authorizes, and those are different actions. The tool
		// path's own arm below words this for the endpoint that publishes
		// metadata; this is the same refusal for every other path.
		recordJWTRejection(ctx, jwtRejectionWrongResource)
		return unauthenticated("this host has no configured public address, so it cannot " +
			"state the resource a token must name"), nil
	}
	resourceConfined := ""
	if binding == resourceBound {
		solutionID, isSolutionPath := solutionIDFromPath(path)
		switch {
		case isSolutionPath && resourceAudienceAdmits(resource, solutionID, s.publicBase):
			// The solution its own resource names. Admitted, and said: the
			// proxy forwards no bearer to a solution, and states this value
			// to the authority when it asks for the Work Context the solution
			// receives instead, so what is issued is held to the solution the
			// resource names (forwardUpstreamCredential). It reads which
			// credential it holds from this value, never from a second parse.
			resourceConfined = resource
		case isWorkContextMintPath(path):
			// THE ONE HOST ROUTE (isWorkContextMintPath carries the reasoning).
			//
			// Admitted, and carried forward as a confinement rather than dropped:
			// the resource travels to the mint in x-codefly-resource below, so what
			// accounts issues is held to the consumer this credential was delivered
			// to. Admitting the route without saying which resource asked would hand
			// the mint a credential it could not tell from an unbound session, which
			// is the confinement removed rather than relocated.
			resourceConfined = resource
		default:
			recordJWTRejection(ctx, jwtRejectionWrongResource)
			return unauthenticated("the token presented was issued for a different " +
				"resource than this endpoint"), nil
		}
	}
	if _, isSolutionPath := solutionIDFromPath(path); isSolutionPath {
		base := s.publicBase
		switch {
		case isSolutionToolRequestPath(path):
			// SP-SOL-07 (register finding SA-F-MCPAUD): a solution's tool
			// endpoint is an OAuth protected resource in its own right, so it
			// admits only a token ISSUED FOR it. A token naming just the host
			// audience is a credential for the host's own API, and the whole
			// point of the resource indicator is that one audience is not the
			// other: a client, a solution or an intermediary holding a host
			// token must not be able to act at a tool endpoint with it.
			//
			// This is deliberately stricter than issue #1003's original wording,
			// which also admitted the session-kind token. The register's
			// invariant wins: nothing that is not addressed to this endpoint
			// reaches it.
			if base == "" {
				// Fail closed, by name. Without a configured public address this
				// process cannot state which resource it requires, so it cannot
				// judge a token against it — and the challenge it would emit
				// would carry no absolute URL for a client to follow.
				recordJWTRejection(ctx, jwtRejectionWrongResource)
				return unauthenticated("this host has no configured public address, " +
					"so it cannot state the resource this endpoint requires"), nil
			}
			if binding == resourceUnbound {
				recordJWTRejection(ctx, jwtRejectionGenericAudience)
				return unauthenticated("this endpoint requires a token issued for its own " +
					"resource; the token presented names only the host. Authorize for " +
					"this resource and retry"), nil
			}
			// Which resource it must be is already settled: the confinement
			// above admitted this token only at the solution its own resource
			// names, so reaching here means the two agree. What is left for this
			// arm is the rule confinement cannot express — that an UNBOUND
			// credential is refused at a tool endpoint even though it is
			// perfectly good everywhere else on this host.
		}
	}
	hdrs := []*corev3.HeaderValueOption{
		hdr("x-user-id", claims.Subject),
		hdr("x-org-id", claims.OrgID),
		hdr("x-org-role", claims.OrgRole),
		hdr("x-platform-role", claims.PlatformRole),
		hdr("x-session-id", claims.SessionID),
		// The credential this request actually presented. Upstream audit
		// attribution reads this rather than inferring the kind from an
		// authorization artifact: scopes are an API key's ceiling, and a key
		// carrying none would otherwise be indistinguishable from a session.
		hdr("x-credential-kind", credentialKindSession),
	}
	if resourceConfined != "" {
		// The resource this credential was issued for, stamped on the paths where
		// a resource-bound credential is admitted AS a confined one: the
		// delegation mint, and the routes of the solution the resource names,
		// where the proxy states it to the authority for the Work Context that
		// solution is handed.
		//
		// At the mint, accounts reads it as the ceiling: it resolves the installed
		// consumer the resource names and refuses an organization other than this
		// credential's, an audience that consumer does not declare, and scopes
		// outside its installation's standing grants (StartTask). Empty is an
		// ordinary unbound session, and allow() stamps the empty value rather
		// than omitting the header, so the two are distinguishable without either
		// being a missing-header inference.
		//
		// Gateway-owned, like every header beside it: the name is on
		// untrustedAuthHeaders AND on canonicalUpstreamAuthHeaders, so a caller
		// presenting it has its value replaced rather than forwarded.
		hdrs = append(hdrs, hdr(resourceConfinementHeader, resourceConfined))
	}
	if claims.MFASatisfied {
		hdrs = append(hdrs, hdr("x-mfa-satisfied", "true"))
	}
	if len(claims.AuthenticationMethods) > 0 {
		hdrs = append(hdrs, hdr("x-authentication-methods", strings.Join(claims.AuthenticationMethods, ",")))
	}
	if claims.AuthenticationTime != nil {
		hdrs = append(hdrs, hdr("x-auth-time", strconv.FormatInt(claims.AuthenticationTime.Unix(), 10)))
	}
	if claims.AssuranceLevel != "" {
		hdrs = append(hdrs, hdr("x-assurance-level", claims.AssuranceLevel))
	}
	if claims.MFAVerifiedAt != nil {
		hdrs = append(hdrs, hdr("x-mfa-verified-at", strconv.FormatInt(claims.MFAVerifiedAt.Unix(), 10)))
	}
	if claims.ActingAsUserID != "" {
		hdrs = append(hdrs, hdr("x-acting-as-user-id", claims.ActingAsUserID))
	}
	if claims.AuthorizedParty != "" {
		// Which registered client the person came through. Audit reads it to
		// attribute the call to both, and the CORS pass binds the request to
		// the origins that client registered.
		hdrs = append(hdrs, hdr(clientIDHeader, claims.AuthorizedParty))
	}
	if claims.Act != nil {
		if encoded, err := json.Marshal(claims.Act); err == nil {
			hdrs = append(hdrs, hdr("x-act", string(encoded)))
		}
	}
	if len(claims.ScopedRoles) > 0 {
		// JSON payload, e.g. {"module-a":["analyst"]}, so downstream services can
		// authorize per-scope roles without calling back into accounts.
		if encoded, err := json.Marshal(claims.ScopedRoles); err == nil {
			hdrs = append(hdrs, hdr("x-scoped-roles", string(encoded)))
		}
	}
	if claims.ScopedRolesTruncated {
		// The grant set exceeded the claim bound; x-scoped-roles is incomplete
		// and a service must fall back to CheckPermission for a full answer.
		hdrs = append(hdrs, hdr("x-scoped-roles-truncated", "true"))
	}
	return s.allow(hdrs), nil
}

// acceptsIssuer reports whether an `iss` is one this gateway trusts. An empty
// candidate never matches, so a token carrying no issuer is refused rather than
// matching an unset slot.
func (s *ExtAuthz) acceptsIssuer(candidate string) bool {
	if candidate == "" {
		return false
	}
	for _, accepted := range s.acceptedIssuers {
		if candidate == accepted {
			return true
		}
	}
	return candidate == s.issuer
}

// resourceAudience returns the one audience value that is not this host's own —
// the RFC 8707 resource the token is bound to — or empty when the token names
// only the host. More than one such value is read as none, matching the
// minter: a token this host produced carries at most one resource, so a second
// is a token it did not produce and must not be treated as a binding.
func classifyResourceAudience(audience jwt.ClaimStrings, hostAudience string) (resourceBindingKind, string) {
	var resources []string
	for _, value := range audience {
		if value == hostAudience {
			continue
		}
		resources = append(resources, value)
	}
	switch len(resources) {
	case 0:
		return resourceUnbound, ""
	case 1:
		if !wellFormedResourceIdentifier(resources[0]) {
			return resourceInvalid, ""
		}
		return resourceBound, resources[0]
	default:
		// Two or more. There is no single resource this token is bound to, so
		// no answer to "is it bound to THIS one" is true of it.
		return resourceInvalid, ""
	}
}

// wellFormedResourceIdentifier reports whether a single audience value is
// shaped like a resource identifier at all.
//
// It mirrors what the authorization endpoint accepts when it ISSUES one
// (accounts' auth.ParseResourceIndicator): an absolute http or https URL with a
// host, no userinfo, no query, no fragment and no opaque part, with plain http
// confined to loopback for local development. The two must agree, because a
// verifier looser than the issuer admits a token no issuance path would have
// produced — and the identifier is supposed to be byte-exact with the URL a
// client dialled, so a query or a fragment in it means the audience names
// something other than the resource it appears to name.
func wellFormedResourceIdentifier(candidate string) bool {
	if candidate == "" || len(candidate) > 2048 || candidate != strings.TrimSpace(candidate) {
		return false
	}
	parsed, err := url.Parse(candidate)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return false
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" ||
		parsed.ForceQuery || parsed.Opaque != "" {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
		return true
	case "http":
		return isLoopbackResourceHost(parsed.Hostname())
	default:
		return false
	}
}

// isLoopbackResourceHost matches the issuer's own loopback rule, for the local
// development origin that is not https.
func isLoopbackResourceHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsLoopback()
	}
	return false
}

// checkAPIKey delegates to the backend for api-key validation.
// We send the plaintext key over TLS; the backend hashes (Vault transit HMAC)
// and verifies, and we just thread the result. What is threaded decides this
// perimeter's own admission, rate limit and routing, and names the caller to
// the upstreams that take the gateway's word; accounts does not, and validates
// the forwarded key again itself.
func (s *ExtAuthz) checkAPIKey(ctx context.Context, key string) (*authv3.CheckResponse, error) {
	if s.internalToken != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-codefly-internal-token", s.internalToken)
	}
	resp, err := s.apiKey.ValidateAPIKey(ctx, &apigen.ValidateAPIKeyRequest{Key: key})
	if err != nil {
		log.Printf("api key validate error: %v", err)
		return unavailable(ctx, err, "api key validation failed"), nil
	}
	if !resp.Valid {
		return unauthenticated("invalid api key"), nil
	}
	// This hop joins the key's scopes into one header and every service splits
	// it on the same comma, so a scope holding one would reach them as scopes
	// the key was never given (`users:read,*:*` is read as the root `*:*`).
	// accounts refuses such a scope when a key is minted and validated; the
	// join does not rely on that.
	for _, scope := range resp.Scopes {
		if strings.Contains(scope, ",") {
			log.Printf("api key refused: accounts returned a scope holding the x-scopes separator")
			return unauthenticated("invalid api key"), nil
		}
	}
	return s.allow([]*corev3.HeaderValueOption{
		hdr("x-user-id", resp.UserId),
		hdr("x-org-id", resp.OrganizationId),
		hdr("x-scopes", strings.Join(resp.Scopes, ",")),
		// Stamped unconditionally, including for a key that carries no scopes:
		// x-scopes is empty for such a key, so it is not a usable signal for
		// "this was a machine credential".
		hdr("x-credential-kind", credentialKindAPIKey),
	}), nil
}

// --- envoy helpers ---

func (s *ExtAuthz) allow(headers []*corev3.HeaderValueOption) *authv3.CheckResponse {
	// Return every canonical identity header, including empty values, so Envoy
	// replaces any caller-supplied value even when the authenticated principal
	// has no value for that field.
	values := make(map[string]string, len(headers))
	for _, header := range headers {
		values[strings.ToLower(header.GetHeader().GetKey())] = header.GetHeader().GetValue()
	}
	headers = headers[:0]
	for _, key := range canonicalUpstreamAuthHeaders {
		headers = append(headers, hdr(key, values[key]))
	}
	// The gateway credential is deliberately not among them. It is what makes
	// accounts believe these headers, and this answer also goes back over the
	// gRPC ext_authz listener to whoever asked — so carrying it here would hand
	// any holder of an ordinary login or API key the means to tell accounts it
	// is any user. The HTTP gateway stamps it itself, only on accounts routes
	// (Gateway.proxyTo); an Envoy calling this check must do the same, or
	// accounts will not trust what it forwards (envoy.go). Here it falls into
	// the remove set below.
	//
	// Every untrusted trust header we did NOT just restamp must be stripped
	// from the upstream request, so a client-spoofed value cannot survive an
	// allow decision. This is the ext_authz check half of the header-lockstep
	// invariant: the strip set is a superset of the stamped set.
	stamped := make(map[string]struct{}, len(headers))
	for _, header := range headers {
		stamped[strings.ToLower(header.GetHeader().GetKey())] = struct{}{}
	}
	var remove []string
	for _, key := range untrustedAuthHeaders {
		if _, ok := stamped[key]; !ok {
			remove = append(remove, key)
		}
	}
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{
				Headers:         headers,
				HeadersToRemove: remove,
			},
		},
	}
}

var canonicalUpstreamAuthHeaders = []string{
	"x-user-id", "x-org-id", "x-org-role", "x-platform-role", "x-roles",
	"x-scoped-roles", "x-scoped-roles-truncated", "x-auth-id", "x-user-email", "x-user-name", "x-session-id",
	"x-acting-as-user-id", "x-act", "x-scopes", "x-credential-kind", "x-mfa-satisfied",
	"x-authentication-methods", "x-auth-time", "x-assurance-level", "x-mfa-verified-at",
	clientIDHeader,
	// The resource a confined credential was issued for. ON THIS LIST, not only
	// appended to the stamped set: allow() rebuilds the response from this list
	// alone, so a header missing from it is silently dropped however carefully it
	// was appended — which would have admitted the mint route with the
	// confinement lost in transit, the one outcome worse than refusing it.
	//
	// Being here also means it is stamped on EVERY allow, empty when the
	// credential names no resource. That is stronger than sending it only when
	// confined: Envoy replaces a caller-supplied value even where the authenticated
	// token has none, so a caller cannot assert a resource by arriving with one on
	// a request that would otherwise carry no such header at all.
	resourceConfinementHeader,
}

// clientIDHeader carries the registered client a request was made through, as
// resolved from the bearer's `azp`. Like every other canonical identity header
// it is stripped from caller input first, so it states what the perimeter
// verified rather than what the caller claimed.
const clientIDHeader = "x-client-id"

// The credential kinds x-credential-kind carries. They name what the perimeter
// authenticated, which is a fact only the perimeter holds: upstream sees the
// resulting identity, not the credential that produced it.
const (
	credentialKindSession = "session"
	credentialKindAPIKey  = "api_key"
)

func unauthenticated(body string) *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(codes.Unauthenticated)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status: &typev3.HttpStatus{Code: typev3.StatusCode_Unauthorized},
				Body:   body,
			},
		},
	}
}

// failureOf is what happened to a check that reached no verdict. The caller's
// own request decides first: a store read or an authority call made under a
// request that ended fails because it ended, whatever the dependency reports.
// Otherwise the error's own code, and Unavailable when it names none (a store
// that did not answer, a check with no dependency configured).
func failureOf(ctx context.Context, err error) codes.Code {
	for _, cause := range []error{ctx.Err(), err} {
		switch {
		case errors.Is(cause, context.Canceled), grpcstatus.Code(cause) == codes.Canceled:
			return codes.Canceled
		case errors.Is(cause, context.DeadlineExceeded), grpcstatus.Code(cause) == codes.DeadlineExceeded:
			return codes.DeadlineExceeded
		}
	}
	if code := grpcstatus.Code(err); code != codes.OK && code != codes.Unknown {
		return code
	}
	return codes.Unavailable
}

// failureCode is the code a failure is answered under: a transient failure
// keeps a code that tells the client to retry, and anything else is Internal.
// Never PermissionDenied: that is a verdict, and a failure reached none.
func failureCode(code codes.Code) codes.Code {
	switch code {
	case codes.Canceled, codes.DeadlineExceeded:
		return code
	case codes.Unavailable, codes.Aborted, codes.ResourceExhausted:
		return codes.Unavailable
	}
	return codes.Internal
}

// unavailable is a Check that reached no verdict: the caller's request ended,
// its deadline passed, or something the check needs (the key set, the
// revocation store, accounts' key validation) did not answer. It is not an
// allow — Envoy denies any status but OK, and the gateway forwards nothing
// (refusalOf) — but its status says what happened rather than
// PermissionDenied, so no consumer reads it as a verdict on the caller.
//
// The denied response carries 503 for Envoy, whose HttpStatus cannot spell
// 499; the gateway answers from the status code instead.
func unavailable(ctx context.Context, err error, body string) *authv3.CheckResponse {
	return &authv3.CheckResponse{
		Status: &status.Status{Code: int32(failureCode(failureOf(ctx, err))), Message: body},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status: &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
				Body:   body,
			},
		},
	}
}

func hdr(key, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header: &corev3.HeaderValue{Key: key, Value: value},
	}
}

// hasLoadedAccessTokenKeys reports whether the ext_authz check has ever acquired an
// access-token key set. The readiness probe reads it; it never fetches, so a
// probe cannot become a way to drive JWKS traffic.
//
// It deliberately does not report staleness. A gateway holding a stale set
// still verifies from it for the grace window, and past that it refuses JWTs
// with 503 per request — but it keeps serving the routes that never carried a
// token (the billing and email webhooks, /assets, /.well-known). Withdrawing
// the whole listener because the key set aged would take those down too, which
// is a larger outage than the one it reports.
func (s *ExtAuthz) hasLoadedAccessTokenKeys() bool {
	return s != nil && s.keys != nil && s.keys.loaded()
}
