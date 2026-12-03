package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// The solution MCP endpoint as an OAuth protected resource (issue #1003).
//
// A solution's MCP surface is `/solutions/<id>/mcp`, served by the solution's
// own runtime and fronted by this gateway. The gateway owns the authentication
// half of it and nothing else: there is no MCP code here, no tool list, no
// protocol handling. What it owns is the three OAuth facts a client needs and
// the one rule only this process can enforce:
//
//  1. An unauthenticated request is answered 401 with `WWW-Authenticate`
//     naming where the resource describes itself (RFC 6750 §3, RFC 9728 §5.1).
//  2. That description — RFC 9728 protected-resource metadata — is served here,
//     because the gateway is the component that decides what a token must look
//     like to get in. A document published by anything else would be a claim
//     about this code made somewhere else.
//  3. A token carrying a resource audience is admitted only at the solution it
//     names. That is the whole point of RFC 8707: a token the person approved
//     for one solution must be refused at another, so one solution's
//     runtime cannot replay it against another's.
//
// The identity headers a solution receives are unchanged by all of this: the
// same ext_authz Check runs, stamps the same `x-user-id`/`x-org-id`/
// `x-session-id`/`x-credential-kind: session`, and the runtime's auth is
// exactly what it was.

const (
	// solutionMCPSegment is the sub-path a solution serves Streamable HTTP on.
	// One segment, no children: an MCP server is a single endpoint, and
	// matching a prefix here would extend the resource binding to paths no
	// resource indicator describes.
	solutionMCPSegment = "mcp"
	// solutionProxyBase is the host frontend's public route to a solution's
	// backend, and on a deployed cell the ONLY one: it forwards the caller's
	// bearer to this gateway and already serves the solution's `.well-known`
	// anonymously. `/solutions/<id>/*` is this gateway's internal surface — not
	// public, and on the public origin a page of the frontend that redirects to
	// login — so a challenge naming it sends a client to a login page instead
	// of a JSON document.
	//
	// Spelled here because this is Go and the frontend is TypeScript
	// (registry.ts solutionProxyBase); TestTheChallengeNamesTheFrontendProxyBase
	// holds the two together.
	solutionProxyBase = "/api/solutions/"
	solutionProxyMid  = "/proxy"
)

// isSolutionMCPPath reports whether a solution sub-path (the suffix after
// `/solutions/<id>/`, with no leading slash) is that solution's MCP endpoint.
func isSolutionMCPPath(subPath string) bool {
	// The whole `mcp` SUBTREE, not the exact segment. An exact match closed
	// `/solutions/<id>/mcp` and left `/solutions/<id>/mcp/` — a spelling every HTTP
	// client and router treats as the same endpoint — admitting a token that names only
	// the host, which is the invariant's whole subject (SP-SOL-07). MCP's own transports
	// also address sub-routes under it (`mcp/messages` for the SSE channel), and those
	// are the same protected resource: a resource identified by a prefix has to be
	// judged by that prefix, or the narrowest spelling becomes the way around it.
	return subPath == solutionMCPSegment ||
		strings.HasPrefix(subPath, solutionMCPSegment+"/")
}

// solutionUpstreamPath is where a solution's runtime serves the sub-path a
// request named under `/solutions/<id>/`.
//
// The MCP endpoint is under `/v1/<id>`, with every route the runtime serves of
// its own, and that is also the route the runtime asks the authority about. It
// is addressed here rather than through the `/v1/<id>` data route because the
// OAuth half of it is enforced on this surface alone: the challenge, the
// resource-bound admission and the installation check.
func solutionUpstreamPath(id, subPath string) string {
	if isSolutionMCPPath(subPath) {
		return "/v1/" + id + "/" + subPath
	}
	return "/" + subPath
}

// isSolutionToolRequestPath reports whether a FULL request path addresses a
// solution's MCP endpoint — the surface the security posture treats as an OAuth
// protected resource in its own right (SP-SOL-07).
//
// It is deliberately narrower than "any solution path". A solution's other
// routes are the product's own API surface, reached by a signed-in person's
// session through the host's pages; requiring a resource-bound token there
// would refuse the product. The tool endpoint is the one a third-party client
// connects to, and the one whose metadata this host publishes, so it is the one
// that must demand a token issued for itself.
func isSolutionToolRequestPath(path string) bool {
	pathOnly, _, _ := strings.Cut(path, "?")
	rest, ok := strings.CutPrefix(pathOnly, solutionPrefix)
	if !ok {
		return false
	}
	_, subPath, found := strings.Cut(rest, "/")
	return found && isSolutionMCPPath(subPath)
}

// publicBaseURL is the operator-trusted public origin of this host, read from
// the `application` configuration group — the same APP_BASE_URL accounts uses
// for the links it mints. It is empty when the deployment has not pinned one.
//
// When it is set, a resource audience must name that exact origin, so a token
// minted against some other host's spelling of this solution is refused. When
// it is not (local development, where no runtime port is pinned), the origin
// cannot be checked and only the solution the resource names is — which is
// still what stops one solution's token reaching another, and is the property
// the gateway exists to enforce.
func publicBaseURL() string {
	return strings.TrimSuffix(strings.TrimSpace(workspaceEnv("application", "APP_BASE_URL")), "/")
}

// workContextMintProcedure is the one of this host's OWN procedures that a
// resource-bound token reaches: the delegation mint. It is the full gRPC/Connect
// procedure name, which is also the request path on both transports.
//
// Named as a constant and compared whole. A prefix match would admit any
// procedure beginning with it, and this is the one place where the difference
// between "this exact mint" and "anything that looks like it" is the whole
// property.
const workContextMintProcedure = "/saas.accounts.v1.WorkContextService/StartTask"

// isWorkContextMintPath reports whether a FULL request path addresses the
// delegation mint.
//
// Why the mint is admitted at all:
//
// A resource-bound token is held by a third-party MCP client. Confinement
// exists so that credential cannot act as the person anywhere but the resource
// it names. The claim that nothing legitimate needed a host route was wrong: a
// runtime's MCP viewer path derived a module gateway by minting a viewer-owned
// Work Context here, carrying the viewer's bearer beside its own workload
// attestation. The gateway no longer hands a solution that bearer: the
// solution receives the person's Work Context at it instead
// (forwardUpstreamCredential) and derives from that. The route stays admitted
// for a holder of the token itself, bounded as below, until no runtime that
// was built against the forwarded bearer remains; nothing this gateway
// forwards can reach it.
//
// So the mint is admitted and no other procedure of this host's is. Everything
// else a resource token could otherwise have reached — this host's own API, the
// rest of the Work Context surface — stays refused, which is the escape the
// confinement was added to close.
//
// What the mint then ISSUES is bounded on the accounts side, from the stamped
// resource and the stamped installation: the viewer's own authority, the host
// audience vocabulary, and the installed consumer's declared audiences and
// standing grants all have to admit it (see accounts' StartTask).
//
// A DECLARED MODULE's routes are the one other place such a credential is
// admitted, and not by this function: they are not a host procedure, and the
// admission is a pairing with a verified capability for that module rather than
// a path (gateway_module_capability.go).
func isWorkContextMintPath(path string) bool {
	pathOnly, _, _ := strings.Cut(path, "?")
	return pathOnly == workContextMintProcedure
}

// resourceAudienceAdmits reports whether a token's resource audience permits a
// request to solutionID. The audience must be a URL naming that solution's MCP
// endpoint, at this host's configured origin when one is configured.
//
// A token with no resource audience never reaches here: the caller treats an
// unbound session token as admissible, which is what keeps the browser's own
// session and the first registered client working at a solution's surface.
// resourceBindingKind is what a token's audience set says about the resource it
// is bound to. Exactly one of three, and never inferred from an empty string:
// "no resource" and "a resource I could not read" are different facts, and
// conflating them makes the second one admissible wherever the first is.
type resourceBindingKind int

const (
	// resourceUnbound: the audience names this host and nothing else — an
	// ordinary session credential, which every surface except a solution's tool
	// endpoint accepts.
	resourceUnbound resourceBindingKind = iota
	// resourceBound: exactly one audience beside the host's, well-formed as a
	// resource identifier. Admitted only at the resource it names.
	resourceBound
	// resourceInvalid: two or more resource audiences, or one whose shape is not
	// a resource identifier. Refused everywhere.
	resourceInvalid
)

func resourceAudienceAdmits(resource, solutionID, publicBase string) bool {
	if publicBase == "" {
		// Without a configured public address this process cannot say what the
		// expected identifier IS, so it cannot find anything equal to it.
		// Accounts refuses to issue a resource-bound token in the same state,
		// so the two sides agree rather than one minting what the other rejects.
		return false
	}
	// EXACT, code-point equality on the whole identifier.
	//
	// Not a parsed comparison of components, and not a case-folded origin. The
	// resource URL IS the audience value this host mints, the gateway publishes
	// that same string as its `resource`, and RFC 9728 §3.3 has the client
	// require the document's `resource` to equal the URL it dialled — no step in
	// that chain folds case or re-renders the URL. A host that treats several
	// spellings as one resource has several resources, and the audience binding
	// means less than it says.
	//
	// The request arrived on this gateway's INTERNAL path; what is compared is
	// the token's audience against the public identifier for the solution that
	// path addresses.
	return resource == solutionMCPResource(publicBase, solutionID)
}

// solutionMCPResource is the one resource identifier this host accepts for a
// solution's tool endpoint: the public proxy route a client actually dials.
// Composed in exactly one place, so admission and the challenge cannot drift.
func solutionMCPResource(publicBase, solutionID string) string {
	return fmt.Sprintf("%s%s%s%s/%s",
		publicBase, solutionProxyBase, solutionID, solutionProxyMid, solutionMCPSegment)
}

// solutionIDFromPath extracts the solution a request path addresses, for the
// audience check. It returns ok=false for every path that is not a solution
// path, which is how a resource-bound token keeps reaching the host's own API:
// the host is where the resource resolves the caller's authority, so the token
// names it too (see the minter's two-audience comment).
func solutionIDFromPath(path string) (string, bool) {
	pathOnly, _, _ := strings.Cut(path, "?")
	rest, ok := strings.CutPrefix(pathOnly, solutionPrefix)
	if !ok {
		return "", false
	}
	id, _, _ := strings.Cut(rest, "/")
	if id == "" || !solutionIDPattern.MatchString(id) {
		return "", false
	}
	return id, true
}

// The frontend forwards this public document to the gateway. The authority-only
// solution runtime handles MCP operations and never needs the host's OAuth configuration.
const protectedResourceMetadataPath = "/.well-known/oauth-protected-resource"

func solutionResourceMetadataPath(solutionID string) string {
	return solutionProxyBase + solutionID + solutionProxyMid + protectedResourceMetadataPath
}

func serveProtectedResourceMetadata(w http.ResponseWriter, r *http.Request, publicBase, solutionID string) {
	if publicBase == "" {
		httpError(w, http.StatusServiceUnavailable, "the host public origin is not configured")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 solutionMCPResource(publicBase, solutionID),
		"authorization_servers":    []string{publicBase},
		"bearer_methods_supported": []string{"header"},
	})
}

// stampResourceChallenge puts the RFC 6750 / RFC 9728 challenge on a denied
// request to a solution's surface. It is what starts an MCP client's discovery
// chain: the client reads `resource_metadata`, fetches the document, finds this
// host as the authorization server, and runs the authorization-code flow.
// Without this header a client has nowhere to begin and reports only
// "unauthorized".
//
// Stamped for EVERY protected `/solutions/<id>/*` path, not only the exact
// `/mcp`. The gateway is where such a request is denied — it strips identity,
// runs ext_authz and answers 401 itself, never proxying — so a challenge the
// runtime would have sent can only reach a direct-to-port caller. A 401 here
// without it is a dead end, and that was true for `/solutions/<id>/mcp/` (a
// trailing slash) and for every other solution path. Required by issue #1003's
// comment of 2026-10-04.
func stampResourceChallenge(w http.ResponseWriter, solutionID, publicBase string) {
	w.Header().Set("WWW-Authenticate",
		bearerChallenge(resourceMetadataURL(publicBase, solutionID)))
}

// resourceMetadataURL is the absolute URL of a solution's protected-resource
// metadata document — what a client fetches to learn which authorization server
// to use. Empty when this host has no configured public address, because there
// is then no absolute URL to name.
//
// RFC 9728 and RFC 6750 require an absolute URI, and a header value carries no
// document base for a client to resolve a relative one against: a path here is
// not a weaker answer, it is an unusable one, leaving a client to reject the
// challenge or dial its own guess at the origin.
func resourceMetadataURL(publicBase, solutionID string) string {
	if publicBase == "" {
		return ""
	}
	return fmt.Sprintf("%s%s", publicBase, solutionResourceMetadataPath(solutionID))
}

// bearerChallenge renders the RFC 6750 §3 `WWW-Authenticate` value for a 401:
// the token was not accepted, and — when there is one to give — where the
// resource describes itself.
//
// Without a metadata URL the challenge still says `invalid_token`, because
// "you must authenticate" is what a 401 means and remains true. Where to do so
// is then in the response body, which names the missing configuration.
func bearerChallenge(resourceMetadata string) string {
	if resourceMetadata == "" {
		return `Bearer error="invalid_token"`
	}
	return fmt.Sprintf(`Bearer error="invalid_token", resource_metadata=%q`, resourceMetadata)
}

// legacyTokenIssuer is the literal `iss` accounts minted before it published
// RFC 8414 metadata. Spelled here rather than imported: the gateway is its own
// Go module and may not depend on accounts. TestTokenIssuerMatchesAccounts
// holds the two together.
const legacyTokenIssuer = "saas-starter"

// gatewayTokenIssuer is the `iss` accounts mints today — the configured public
// base URL, or the literal when none is configured. Derived from the same
// APP_BASE_URL both sides read, so the two cannot be configured apart.
func gatewayTokenIssuer() string {
	if base := publicBaseURL(); base != "" {
		return base
	}
	return legacyTokenIssuer
}

// gatewayAcceptedIssuers is what verification admits besides the minted one:
// the literal, while tokens minted under it are still unexpired. A deployment
// that never moved mints the literal anyway, so the extra entry is a no-op
// there rather than a second trusted issuer.
func gatewayAcceptedIssuers() []string {
	return []string{legacyTokenIssuer}
}

// solutionIDFromResource is the inverse of solutionMCPResource: the solution a
// resource identifier names, or ok=false when the value is not an identifier
// this host would have minted.
//
// Built by RECONSTRUCTION, not by parsing. It takes the candidate id out of the
// expected position and then requires solutionMCPResource to rebuild the exact
// string that arrived, so anything the two spellings disagree about — a
// different base, an extra segment, a trailing slash, a different case — fails
// rather than resolving to a solution it half-matches. The confinement is only
// as good as the identity of the thing it names, and a lenient reverse parse is
// how a token for one solution comes to name another.
func solutionIDFromResource(resource, publicBase string) (string, bool) {
	if publicBase == "" {
		return "", false
	}
	rest, ok := strings.CutPrefix(resource, publicBase+solutionProxyBase)
	if !ok {
		return "", false
	}
	id, _, found := strings.Cut(rest, "/")
	if !found || id == "" || !solutionIDPattern.MatchString(id) {
		return "", false
	}
	if solutionMCPResource(publicBase, id) != resource {
		return "", false
	}
	return id, true
}
