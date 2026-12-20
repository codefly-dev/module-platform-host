package main

// HTTP API gateway behind the frontend product entry.
//
// The browser talks only to the frontend origin. Next.js forwards exact API
// routes here and authenticates the observed browser origin with Codefly's
// internal service token. An Envoy may also call the gRPC ext_authz endpoint,
// but must then stamp the gateway credential on accounts routes itself: the
// Check answer never carries it (see ExtAuthz.allow and envoy.go).
//
// Routing is WHITELIST-ONLY: backend endpoints come from generated and
// explicit REST/Connect catalogs. Frontend pages are never proxied by this
// service. Everything else returns 404.

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/codefly-dev/core/workcontext"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
)

// Gateway is an HTTP reverse proxy that delegates auth decisions to a
// ExtAuthz (in-process) and forwards allowed requests to upstream services.
// Route matching is driven entirely by the static RouteMatcher — no prefix
// matching, no implicit exposure.
type Gateway struct {
	authz             *ExtAuthz
	matcher           *RouteMatcher
	upstreams         map[string]*url.URL // service name → upstream URL
	selfHandler       http.Handler        // handler for "self" routes (health checks)
	rateLimiter       *RateLimiter
	requiredUpstreams []string
	// hop is the hop this gateway stands as in front of every composed module
	// (gateway_hop.go); nil when the composition names none for it, and then no
	// module path is served.
	hop *hopRole
	// solutions is this replica's view of the durable solution registry: the
	// authority is accounts, and the cache converges on it (#534).
	solutions *solutionRegistryCache
	// clients is this replica's view of the registered-client registry: which
	// browser origins each first-party client speaks from (track 0016).
	clients *clientRegistryCache
	// registeredTransport guards declared upstream DNS/address resolution,
	// for a solution exactly as for a module: plain HTTP to where the Codefly
	// SDK resolved the route, re-validated at dial time;
	// catalog upstreams keep the default transport.
	registeredTransport http.RoundTripper
	// solutionEntitlements answers what one viewer may use (#949). Set after
	// construction, like workContext: a nil client fails the entitlement surface
	// closed rather than answering an empty projection, which would retract every
	// solution a viewer is currently using.
	solutionEntitlements solutionEntitlementClient
	workContext          *workContextVerifier
	// personContexts mints what a solution receives in place of the person's
	// session: their Work Context at that one solution, issued by the
	// authority for the current request
	// (forwardUpstreamCredential). It is the holder the hop's browser path
	// uses for a module, standing on its issuer alone. Set after construction;
	// nil mints nothing, and a solution that declares an authority principal
	// is then refused rather than handed the session.
	personContexts *hopRole
	solutionApps   bool
}

// NewGateway constructs a gateway with explicit route matching.
// upstreams maps service names (from routes.codefly.yaml) to their URLs.
// rateLimiter may be nil to disable rate limiting. solutionRegistry is the
// durable registry client; a nil one leaves the solution surface answering
// "registry unavailable" rather than silently serving an empty registry.
// clientRegistry is the registered-client registry; a nil one grants no
// cross-origin access, which is how the gateway behaved before clients were
// registrable.
func NewGateway(
	authz *ExtAuthz,
	matcher *RouteMatcher,
	upstreams map[string]*url.URL,
	rateLimiter *RateLimiter,
	solutionRegistry solutionRegistryClient,
	clientRegistry clientRegistryClient,
) *Gateway {
	g := &Gateway{
		authz:               authz,
		matcher:             matcher,
		upstreams:           upstreams,
		rateLimiter:         rateLimiter,
		requiredUpstreams:   matcher.RequiredServices(),
		solutions:           newSolutionRegistryCache(solutionRegistry),
		clients:             newClientRegistryCache(clientRegistry),
		registeredTransport: newModuleUpstreamTransport(net.DefaultResolver),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", g.healthHandler)
	mux.HandleFunc("/ready", g.readyHandler)
	// Backwards compat: any other self-route returns basic OK.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	g.selfHandler = mux
	return g
}

// healthHandler is process-only liveness. Dependency state belongs to /ready.
func (g *Gateway) healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

// readyHandler returns 200 when the ext_authz check is ready to serve traffic.
// Every service referenced by the exact route catalog must be configured and
// reachable; a partial deployment must not receive traffic.
func (g *Gateway) readyHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if g.authz == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"not ready","reason":"ext_authz not initialized"}`)
		return
	}

	if len(g.requiredUpstreams) == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"not ready","reason":"no routed upstreams"}`)
		return
	}

	for _, name := range g.requiredUpstreams {
		u, configured := g.upstreams[name]
		if !configured {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"status":"not ready","reason":"missing upstream","service":%q}`, name))
			return
		}
		addr := u.Host
		if addr == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"status":"not ready","reason":"invalid upstream","service":%q}`, name))
			return
		}
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err != nil {
			log.Printf("readiness: upstream %s (%s) unreachable: %v", name, addr, err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, fmt.Sprintf(`{"status":"not ready","reason":"upstream unreachable","service":%q}`, name))
			return
		}
		_ = conn.Close()
	}

	// A gateway that has never acquired verification keys answers 503 to every
	// authenticated request, so it must not be routed traffic yet; it recovers
	// on its own once the published key set loads. Checked after the upstreams
	// because the key set is published by one of them — an unreachable accounts
	// is the more actionable reason. Staleness deliberately does not fail this
	// probe (see ExtAuthz.hasLoadedAccessTokenKeys).
	if !g.authz.hasLoadedAccessTokenKeys() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"not ready","reason":"access-token verification keys never loaded"}`)
		return
	}

	// Publication is necessary only when this composition configures a hop.
	// The front owns lease renewal/expiry; this is not verifier propagation.
	if g.hop != nil && !g.hop.front.Ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"status":"not ready","reason":"hop admission key not published"}`)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

// ServeHTTP runs one request through: route match → auth check → reverse proxy.
// Unlisted paths are rejected with 404. Every request must match an explicit
// entry in the route config.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Reserve this entry even when disabled. It must never fall through to
	// a published module, a catalog proxy or cross-origin preflight.
	if r.URL.Path == solutionAppsPath || strings.HasPrefix(r.URL.Path, solutionAppsPath+"/") {
		g.serveSolutionApps(w, r)
		return
	}
	// This explicit frontend entry can reach only published person operations.
	// Even a refusal is terminal; it must never enter internal dispatch below.
	if r.URL.Path == browserModulePrefix || strings.HasPrefix(r.URL.Path, browserModulePrefix+"/") {
		g.serveBrowserModule(w, r)
		return
	}
	// A presented Work Context is verified at the edge, but NOT here: it is
	// verified against the audience of the route it was presented to, so the route
	// has to be resolved first. Each routing destination below calls
	// rejectInvalidWorkContext with the audience its own resolution produced, and a
	// path that resolves to no route reaches the 404 with the verifier never
	// called.
	//
	// This used to run before any routing with no audience expectation at all,
	// which meant a capability minted for one solution verified cleanly on another
	// solution's route and was forwarded there: the callee was the only thing that
	// could notice, and it was the callee's own audience check that had to.

	// The module credential exchanges and the CORS preflight run before routing by
	// design (the internal-token header has not been stripped yet), so a capability
	// presented to one of them is checked with NO audience expectation: their
	// destination is accounts, one of this host's own services. The preflight
	// carries no credential at all.
	if strings.HasPrefix(r.URL.Path, modulePrefix) {
		if g.rejectInvalidWorkContext(w, r, "") {
			return
		}
	}

	// A registered client's browser asks permission before it may call at all.
	// Answered from the registry alone and before routing, because a preflight
	// carries no credential and names a path nothing has authorized yet.
	if g.handleCORSPreflight(w, r) {
		return
	}

	// Runtime solution passthrough (/solutions/*): auth-required, ext_authz
	// authoritative, upstream resolved from the runtime registry. Handled
	// before withTrustedFrontendOrigin because the internal registration
	// endpoint authenticates on the X-Codefly-Internal-Token header, which that
	// pass consumes and strips. The proxy sub-path strips every caller identity
	// header itself (stripAllIdentityHeaders + proxyTo), so nothing leaks.
	if g.handleSolutionRequest(w, r) {
		return
	}

	// The module's other startup exchange (/modules/_work-context): the identity
	// it calls the module-facing capability surface with, brokered the same way
	// and gated on the same header this pass has yet to strip.
	if g.handleModuleWorkContext(w, r) {
		return
	}

	// The headless operation exchange (/modules/_operation-context): the same
	// perimeter as the Work Context exchange, for a context addressed to one of
	// the module's installed operation audiences.
	if g.handleModuleOperationContext(w, r) {
		return
	}

	// The source-delegation exchange (/modules/_source-operation-context): the
	// same perimeter, for a context a person's connect-time delegation of a
	// datasource source yields.
	if g.handleModuleSourceOperationContext(w, r) {
		return
	}

	r = g.withTrustedFrontendOrigin(r)

	entry := g.matcher.Match(r.Method, r.URL.Path)
	if entry == nil {
		// The generated + explicit catalog is the authority and always wins: a
		// module's published routes are tried ONLY once the catalog has no match,
		// so a module can never shadow a catalog route. A module call goes
		// through the hop (gateway_hop.go), never to the module directly. A path
		// no module publishes falls through to the 404 below.
		if g.serveBrowser(w, r) {
			return
		}
		// NO ROUTE RESOLVED, so the verifier was never called: a forged capability
		// on a path this host does not expose is answered as the unexposed path it
		// is, without a JWKS fetch or a signature check.
		log.Printf("WARN: blocked request: method=%s path=%s reason=no_matching_route", r.Method, r.URL.Path)
		httpError(w, http.StatusNotFound, "endpoint not exposed")
		return
	}
	// A catalog route's destination is one of this host's own services, which has
	// no audience of its own — the hop's name is never one — so the token is held
	// to its signature and window and nothing more.
	if g.rejectInvalidWorkContext(w, r, "") {
		return
	}
	if labeler, ok := otelhttp.LabelerFromContext(r.Context()); ok {
		labeler.Add(semconv.HTTPRoute(entry.Path))
	}

	// Self-service routes (health checks) — no auth, no proxy.
	if entry.Service == "self" {
		g.selfHandler.ServeHTTP(w, r)
		return
	}

	// THERE IS NO SOLUTION MINT AT THIS EDGE ANY MORE. This read a solution's
	// signed, solution-bound REGISTRATION credential and asserted, to accounts,
	// which registered solution was minting. That credential was issued by
	// runtime self-registration, which this branch deletes, so the gateway has
	// nothing left to prove the claim from — and an unprovable assertion of
	// which solution is minting is worse than none, because accounts seals a
	// runtime boundary from it.
	//
	// The gateway therefore asserts no solution identity. Both headers are
	// still STRIPPED below — they are in `untrustedAuthHeaders`, under the
	// `solutionIdentityHeader` / `solutionPublisherHeader` constants, which carry
	// the exact spellings accounts reads — so a caller cannot supply what the
	// gateway no longer stamps; they are simply never restamped. Accounts does
	// not merely distrust them either: it REFUSES a request that carries one,
	// because nothing on this host can prove the claim.

	// Identity and trust credentials are never accepted from the public side
	// of the gateway. ExtAuthz.Check only sees the caller's real credential
	// (Authorization); successful checks re-stamp canonical headers below.
	stripAllIdentityHeaders(r)

	// Resolve upstream.
	upstream, ok := g.upstreams[entry.Service]
	if !ok {
		log.Printf("WARN: blocked request: method=%s path=%s reason=no_upstream_for_service_%s", r.Method, r.URL.Path, entry.Service)
		httpError(w, http.StatusBadGateway, "upstream not configured for service")
		return
	}

	// Auth check based on the route's auth requirement.
	switch authMode(entry) {
	case "public":
		// Public route: call Check to get identity headers if a token is present,
		// but don't reject if no token.
		checkResp, err := g.authz.Check(r.Context(), buildCheckRequest(r))
		if refusal, admitted := refusalOf(r.Context(), checkResp, err); !admitted {
			// Only a denial of a request that presented no credential goes on,
			// without identity. A presented credential the check refused is
			// rejected even on a public route, and a check that reached no
			// verdict forwards nothing.
			if refusal.denied && r.Header.Get("authorization") == "" {
				stripAllIdentityHeaders(r)
				g.rateLimitThenProxy(w, r, upstream, entry)
				return
			}
			httpError(w, refusal.httpStatus, refusal.reason)
			return
		}

		// Token present and valid — inject identity headers.
		injectHeaders(r, checkResp.GetOkResponse().GetHeaders())
		g.rateLimitThenProxy(w, r, upstream, entry)

	case "required":
		// Protected route: must have valid auth.
		checkResp, err := g.authz.Check(r.Context(), buildCheckRequest(r))
		if refusal, admitted := refusalOf(r.Context(), checkResp, err); !admitted {
			httpError(w, refusal.httpStatus, refusal.reason)
			return
		}

		injectHeaders(r, checkResp.GetOkResponse().GetHeaders())
		// A resource-confined credential reaches exactly one host route, and only
		// for the consumer it was delivered to. Decided AFTER the projection,
		// because the org and viewer it asks about are what that projection just
		// established from the verified token — and refused before the limiter, so
		// a refusal costs the organization nothing.
		if !g.confineResourceMintToItsConsumer(w, r) {
			return
		}
		// Stamped after the identity projection, so it joins the headers
		g.rateLimitThenProxy(w, r, upstream, entry)

	case "mfa_pending":
		// MFA pending route: ext_authz check handles mfa_token validation.
		// For now, delegate to the same Check flow — the ext_authz check accepts
		// mfa_token on these paths.
		checkResp, err := g.authz.Check(r.Context(), buildCheckRequest(r))
		if refusal, admitted := refusalOf(r.Context(), checkResp, err); !admitted {
			httpError(w, refusal.httpStatus, refusal.reason)
			return
		}

		injectHeaders(r, checkResp.GetOkResponse().GetHeaders())
		g.rateLimitThenProxy(w, r, upstream, entry)

	default:
		log.Printf("WARN: blocked request: method=%s path=%s reason=unknown_auth_type_%s", r.Method, r.URL.Path, authMode(entry))
		httpError(w, http.StatusInternalServerError, "unknown auth type")
	}
}

// rateLimitThenProxy applies rate limiting (if configured) then proxies.
func (g *Gateway) rateLimitThenProxy(w http.ResponseWriter, r *http.Request, upstream *url.URL, entry *RouteEntry) {
	g.rateLimitThenServe(w, r, entry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.proxyTo(w, r, upstream, entry)
	}))
}

// rateLimitThenServe meters a request against its route's budget and then runs
// next.
//
// It exists so that work done BEFORE forwarding can also sit behind the budget.
// The solution proxy needs that: its admission check is an authority call to
// accounts, which costs a scope-tree read per entitlement page, and a request
// that ends in 403 or 503 costs exactly the same as one that is forwarded. With
// the limiter only in front of proxyTo, an authenticated caller could drive that
// cost without limit by asking about solutions it is not entitled to — the
// refusal was free, so there was nothing to exhaust.
func (g *Gateway) rateLimitThenServe(w http.ResponseWriter, r *http.Request, entry *RouteEntry, next http.Handler) {
	// Every forwarded request passes through here, whichever route matched it,
	// so this is where a request is bound to the origins its client registered.
	// Ahead of the limiter, not inside proxyTo: a refusal must not spend the
	// org's budget, and a 429 has to carry the grant or the caller sees an
	// opaque CORS failure instead of the reason it was throttled.
	w, ok := g.authorizeCrossOrigin(w, r)
	if !ok {
		return
	}
	if g.rateLimiter != nil {
		g.rateLimiter.Middleware(limiterFailureModeFor(entry), rateLimitClassFor(entry), entry.AuthenticationFactorAttempt, next).ServeHTTP(w, r)
		return
	}
	next.ServeHTTP(w, r)
}

// rateLimitClassFor reads the route's declared edge budget class. A nil entry
// cannot happen on the proxy path, but answering "unspecified" rather than
// dereferencing keeps it to the generic budget instead of a panic.
func rateLimitClassFor(entry *RouteEntry) edgeRateLimitClass {
	if entry == nil {
		return edgeRateLimitClassUnspecified
	}
	return entry.RateLimitClass
}

func limiterFailureModeFor(entry *RouteEntry) limiterFailureMode {
	if entry == nil {
		return limiterFailClosed
	}
	if entry.RateLimitBackendFailClosed {
		return limiterFailClosed
	}
	return limiterFailOpen
}

func (g *Gateway) proxyTo(w http.ResponseWriter, r *http.Request, upstream *url.URL, entry *RouteEntry) {
	// The caller's Connection header is applied here, before ReverseProxy
	// applies it after every header below is stamped.
	removeCallerConnectionOptions(r.Header)

	// Public origin and gateway credentials are backend capabilities owned by
	// this process. They are stamped after all caller-supplied trust headers
	// have been removed, including for public Accounts routes without a bearer
	// token. Never expose these capabilities to the frontend upstream.
	//
	// The credential makes accounts believe the origin stamped beside it (and
	// the admitted installation, where one was set) and nothing about who is
	// calling: accounts verifies the bearer this request still carries.
	r.Header.Del("X-Codefly-Gateway-Token")
	r.Header.Del("X-Codefly-Internal-Token")
	r.Header.Del("X-Codefly-Public-Origin")
	if isAccountsRoute(entry) && g.authz != nil && g.authz.gatewayToken != "" {
		r.Header.Set("X-Codefly-Gateway-Token", g.authz.gatewayToken)
		if publicOrigin, ok := publicOriginFor(r); ok {
			r.Header.Set("X-Codefly-Public-Origin", publicOrigin)
		}
	}
	if isRuntimeRegisteredRoute(entry) {
		// The cookie NEVER travels to a declared upstream, whatever the bearer
		// does. Two independent decisions, because they were one and the broader
		// one silently carried the narrower: a request on the tool path skipped
		// the whole removal and forwarded `Cookie` with it.
		//
		// Nothing upstream can have a use for it. This perimeter refuses a cookie
		// AS a credential by name (see ExtAuthz.Check), so a cookie reaching an
		// upstream is a host session credential arriving somewhere that cannot
		// present it back here — carrying the refresh credential's value to a
		// third party for no purpose it could serve.
		removeCallerCookie(r.Header)
		// The bearer is a separate decision, made where the solution proxy
		// knows which solution this is: forwardUpstreamCredential withholds the
		// person's session and hands the solution a credential addressed to
		// it alone.
	}
	if entry != nil && entry.UpstreamPath != "" {
		r.URL.Path = entry.UpstreamPath
		r.URL.RawPath = ""
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	if isRuntimeRegisteredRoute(entry) && g.registeredTransport != nil {
		// A declared upstream — module or solution — is where the Codefly SDK
		// resolved an endpoint the composition wrote, reached over plain HTTP
		// inside the cell's mesh; re-validate the resolved address at dial
		// time (SSRF / DNS-rebinding defense). Catalog upstreams keep the default
		// transport.
		proxy.Transport = g.registeredTransport
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		if entry != nil && entry.staticUpstreamError {
			// The dial detail stays in this log (SP-GW-13): a caller of a route
			// that asks for it learns only that the upstream failed.
			log.Printf("WARN: upstream error: service=%s err=%v", entry.Service, err)
			httpError(w, http.StatusBadGateway, "upstream error")
			return
		}
		httpError(w, http.StatusBadGateway, "upstream error: "+err.Error())
	}
	proxy.ServeHTTP(w, r)
}

// removePersonsSessionCredential strips the caller's own credential from a
// request before it reaches a solution (SP-GW-07): the host access token
// carries a host-wide audience and the person's full authority, an API key
// lasts as long as the key does, and a resource-bound token is still admitted
// at the delegation mint, so none is a credential any single upstream should
// hold. The Cookie goes with it: the gateway has already resolved identity
// from it, and it carries the refresh credential's value.
//
// The solution proxy calls it on every authenticated request it forwards
// (forwardUpstreamCredential), which puts in its place a Work Context
// addressed to that solution, and on the anonymous module-federation surface,
// where no ext_authz runs. A solution still receives the identity ext_authz
// stamped (the subject, the tenant, the session, the credential kind, the
// scope ceiling), which names the caller without carrying their authority.
//
// Catalog routes are untouched: accounts is the host's own API, where the
// session is the credential.
func removePersonsSessionCredential(h http.Header) {
	h.Del("Authorization")
	h.Del("Cookie")
	h.Del("Proxy-Authorization")
}

// removeCallerCookie strips the caller's cookies alone, which is the part of the
// removal above that has no consumer contract to break.
//
// A declared upstream is reached through this gateway, and this gateway does not
// accept a cookie as a credential — it answers 401 and says so. So a cookie
// forwarded there can authenticate nothing; what it can do is hand a third-party
// pod the refresh credential's value, which is the longest-lived thing a browser
// holds. The gateway has also already resolved identity from it by this point, so
// an upstream reading it learns nothing it is not told in a header.
func removeCallerCookie(h http.Header) {
	h.Del("Cookie")
}

// removeCallerConnectionOptions applies the caller's Connection header to the
// caller's own headers, so it can never remove one this gateway stamped.
//
// httputil.ReverseProxy deletes every header named in Connection (RFC 9110
// §7.6.1) when it forwards — after the identity headers and the gateway
// credential are on the request. Left to it, `Connection: X-Scopes` on an
// API-key request reached accounts with the gateway credential and no scope
// ceiling, which accounts reads as an interactive session with the key owner's
// whole authority; X-Credential-Kind, X-Client-Id and the credential itself
// could be named away the same way.
//
// Every name in untrustedAuthHeaders was stripped from caller input on every
// proxy path before anything was stamped, so a value under one of those names
// is this gateway's and no Connection option removes it. Any other header the
// caller named is removed here, exactly as ReverseProxy would have removed it.
// Connection is then reduced to the one option ReverseProxy still reads —
// Upgrade, to carry a protocol upgrade — so it has nothing left to delete.
func removeCallerConnectionOptions(h http.Header) {
	upgrade := false
	for _, value := range h.Values("Connection") {
		for _, option := range strings.Split(value, ",") {
			option = textproto.TrimString(option)
			switch {
			case option == "":
			case strings.EqualFold(option, "Upgrade"):
				upgrade = true
			case isGatewayOwnedHeader(option):
			default:
				h.Del(option)
			}
		}
	}
	h.Del("Connection")
	if upgrade {
		h.Set("Connection", "Upgrade")
	}
}

// isGatewayOwnedHeader reports whether name is one only this gateway may set on
// a forwarded request: the identity headers, the trust credentials and the
// verified public origin.
func isGatewayOwnedHeader(name string) bool {
	for _, owned := range untrustedAuthHeaders {
		if strings.EqualFold(name, owned) {
			return true
		}
	}
	return false
}

type trustedFrontendOriginContextKey struct{}

func (g *Gateway) withTrustedFrontendOrigin(r *http.Request) *http.Request {
	claimedOrigin := r.Header.Get("X-Codefly-Public-Origin")
	presentedToken := r.Header.Get("X-Codefly-Internal-Token")
	r.Header.Del("X-Codefly-Public-Origin")
	r.Header.Del("X-Codefly-Internal-Token")

	if g.authz == nil || !g.authz.acceptsInternalToken(presentedToken) {
		return r
	}
	origin, err := canonicalPublicOrigin(claimedOrigin)
	if err != nil {
		return r
	}
	ctx := context.WithValue(r.Context(), trustedFrontendOriginContextKey{}, origin)
	return r.WithContext(ctx)
}

// publicOriginFor is THIS HOST's public origin, and only ever that: the WebAuthn
// relying party a credential is bound to, the base of an emailed link, and the
// origin the host's own /auth/callback is validated against.
//
// One caller can establish it — the host's own frontend, which proves it by
// presenting the cluster-internal token alongside the origin it resolved
// server-side, and whose value accounts then honours only where it equals the
// configured one.
//
// A REGISTERED CLIENT'S OWN ORIGIN IS NOT THIS VALUE, and used to be returned
// here. A client's CORS origin and the host's public origin are different facts
// about different parties: an add-in served from https://addin.example is
// entitled to call this host from there, which authorizeCrossOrigin decides, and
// that entitlement says nothing about which origin the host mints links at or
// binds an authenticator to. Collapsing the two sent the client's origin to
// accounts AS the host's, where pinning the host origin then refused the request
// outright — so the two meanings were not merely conflated, they were in
// contradiction the moment an operator configured the host origin at all.
//
// Nothing is lost by separating them. A registered client's redirect target is
// authorized against the URIs its own registration declares
// (RegisteredClient.AllowsRedirect), never against a public origin, and that
// type's own comment is explicit that its redirects and its origins are
// independent "and deriving one from the other would silently widen whichever
// was not declared". This is that rule applied one hop further out.
func publicOriginFor(r *http.Request) (string, bool) {
	return trustedFrontendOrigin(r.Context())
}

func trustedFrontendOrigin(ctx context.Context) (string, bool) {
	origin, ok := ctx.Value(trustedFrontendOriginContextKey{}).(string)
	return origin, ok && origin != ""
}

func isAccountsRoute(entry *RouteEntry) bool {
	if entry == nil {
		return false
	}
	return entry.Service == "accounts" || entry.Service == "accounts_connect"
}

// buildCheckRequest translates an incoming *http.Request into an Envoy
// ext_authz CheckRequest. Headers are lowercased and joined, same as
// Envoy would present them to the ext_authz server.
func buildCheckRequest(r *http.Request) *authv3.CheckRequest {
	headers := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		if len(v) == 0 {
			continue
		}
		headers[strings.ToLower(k)] = strings.Join(v, ",")
	}
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  r.Method,
					Path:    r.URL.Path,
					Host:    r.Host,
					Headers: headers,
				},
			},
		},
	}
}

// injectHeaders writes the ext_authz OkResponse headers onto the incoming
// request before forwarding to the upstream. Existing header values are
// replaced — the ext_authz check is authoritative for identity.
func injectHeaders(r *http.Request, headers []*corev3.HeaderValueOption) {
	stripAllIdentityHeaders(r)
	for _, h := range headers {
		key := h.GetHeader().GetKey()
		val := h.GetHeader().GetValue()
		if key == "" {
			continue
		}
		r.Header.Set(key, val)
	}
}

// rejectInvalidWorkContext fails closed on a presented-but-invalid Work Context,
// against the audience of the ROUTE it was presented to.
//
// It returns true when it has answered the request (401), which the caller must
// treat as terminal. A request without the header, or with a header the edge is
// not configured to verify, is left untouched for the normal routing path.
//
// THE ROUTE IS RESOLVED BEFORE THE TOKEN IS JUDGED, which is why `expected` is a
// parameter rather than something this function works out. Every call site passes
// the audience its own resolution produced:
//
//   - a solution route passes `solution:<binding-id>` of the binding the route
//     resolved to, from the SAME carried resolution that chose the upstream;
//   - a declared module route passes the module capability audience;
//   - a catalog route passes EMPTY — its destination is one of this host's own
//     services, and the hop's own name is never an audience;
//   - a path that resolves to NO route never reaches here at all, so the verifier
//     is never called for a request that was going to be a 404.
//
// A-for-B therefore refuses with the audience error rather than with a 404: the
// route resolves, and the capability presented to it names another consumer.
func (g *Gateway) rejectInvalidWorkContext(w http.ResponseWriter, r *http.Request, expected ...string) bool {
	_, rejected := g.verifiedWorkContext(w, r, expected...)
	return rejected
}

// verifiedWorkContext is rejectInvalidWorkContext with what the hop inspected
// handed back, for the one caller that holds the capability to more than its
// audience.
//
// The result is nil in three different situations, which is why the second
// return value exists rather than a nil check standing in for it: this edge
// verifies no capability at all (`g.workContext == nil`), the request presents
// none, or one was presented and refused. The first two are "carry on", the
// third is terminal — and a caller that read "no claims" as the first would
// admit a request whose capability had just been refused.
func (g *Gateway) verifiedWorkContext(
	w http.ResponseWriter, r *http.Request, expected ...string,
) (*workcontext.Inspected, bool) {
	if g.workContext == nil {
		return nil, false
	}
	raw := r.Header.Get(carrier.HeaderName)
	if raw == "" {
		return nil, false
	}
	inspected, err := g.workContext.Inspect(r.Context(), raw, expected...)
	if err != nil {
		// Log the cause (not the token) so a wall of 401s can be told apart:
		// a bad/forged capability reads differently here from a JWKS the edge
		// cannot reach, which the static 401 body deliberately does not reveal.
		log.Printf("WARN: blocked request: method=%s path=%s reason=invalid_work_context err=%v", r.Method, r.URL.Path, err)
		httpError(w, http.StatusUnauthorized, "invalid work context")
		return nil, true
	}
	return inspected, false
}

// stripAllIdentityHeaders removes every identity header from the request, in
// both the spellings an upstream can read one under: its own name, and any
// grpc-metadata- prefixed name. Every proxy path runs it before ext_authz
// re-stamps identity, so a caller cannot spoof identity by setting headers
// directly.
func stripAllIdentityHeaders(r *http.Request) {
	for _, k := range untrustedAuthHeaders {
		r.Header.Del(k)
	}
	for k := range r.Header {
		if len(k) >= len(grpcMetadataHeaderPrefix) && strings.EqualFold(k[:len(grpcMetadataHeaderPrefix)], grpcMetadataHeaderPrefix) {
			delete(r.Header, k)
		}
	}
}

// grpcMetadataHeaderPrefix is grpc-gateway's prefix for "forward the rest of
// this name as gRPC metadata" (runtime.MetadataHeaderPrefix). An upstream that
// transcodes REST to gRPC through grpc-gateway — accounts does — reads
// Grpc-Metadata-X-User-Id as x-user-id, beside the x-user-id this gateway
// stamps, so stripping identity by exact name alone would let a caller assert
// any identity header on a request that also carries the gateway credential.
// Nothing a caller may legitimately ask of an upstream travels this way, so
// every such header is dropped, not only the identity names.
const grpcMetadataHeaderPrefix = "grpc-metadata-"

var untrustedAuthHeaders = []string{
	// Only the protected listener consumes the waypoint assertion. Neither
	// that assertion nor a caller's own copy belongs on a proxied request.
	"x-forwarded-client-cert", workloadPresenterHeader,
	"x-user-id", "x-org-id", "x-org-role", "x-platform-role", "x-roles",
	"x-scoped-roles", "x-scoped-roles-truncated",
	"x-auth-id", "x-user-email", "x-user-name", "x-session-id",
	"x-acting-as-user-id", "x-act", "x-scopes", "x-credential-kind", "x-mfa-satisfied",
	"x-authentication-methods", "x-auth-time", "x-assurance-level", "x-mfa-verified-at",
	"x-codefly-gateway-token", "x-codefly-internal-token", "x-codefly-public-origin",
	appActorHeader,
	"x-codefly-module-secret", "x-codefly-solution-secret", "x-codefly-solution-registration",
	// The gateway's former assertion of which registered solution is minting a
	// Work Context, and of its publisher. They select the runtime boundary
	// accounts seals, so a caller that could set them would mint under another
	// solution's boundary. THE GATEWAY NO LONGER STAMPS EITHER — the
	// registration credential they were proved from is deleted — but they stay
	// on this list, because stripping them is what stops a caller supplying
	// them, and that matters more now than when something restamped them.
	//
	// Written as the CONSTANTS, never as literals. A literal here was wrong once:
	// `"x-codefly-solution-identity"` was spelled for a header accounts does not
	// read, so `x-codefly-solution-id` passed the strip untouched and a caller
	// through this gateway could assert any solution's identity to accounts,
	// which trusts the header beside a valid gateway token.
	solutionIdentityHeader,
	solutionPublisherHeader,
	clientIDHeader,
	// The resource a confined credential was issued for. Stamped by ext_authz on
	// the paths that admit such a credential, and read by accounts as a
	// ceiling on what the mint may issue — so a caller able to set it could lift
	// its own confinement, or impose one on somebody else's request.
	resourceConfinementHeader,
	// WHICH INSTALLATION the authority admitted this request under. It selects
	// the consent a confined mint is held to, and it is what a solution's
	// runtime names on every mint it makes, so a caller able to set it would
	// choose its own ceiling — or spend another organization's installation.
	installationConfinementHeader,
}

// resourceConfinementHeader carries the RFC 8707 resource a credential is bound
// to, from the ext_authz check to the Work Context mint. It is stamped on every
// allow decision — empty for an ordinary session, the resource identifier for a
// confined credential — so accounts reads a VALUE rather than inferring anything
// from a header's absence, and a caller cannot assert one by supplying it.
const resourceConfinementHeader = "x-codefly-resource"

// installationConfinementHeader carries WHICH installation the entitlement
// authority admitted a request under, from the hop that resolved the consent to
// the services that need it.
//
// Two readers, one fact:
//
//   - accounts, at a resource-confined Work Context mint, where it is the
//     ceiling: the mint may issue only for an audience this installation
//     declares and within its agent's standing grants.
//   - a solution's runtime, on a proxied request, where it is what the runtime
//     must name on every mint of its own. It will not take one from a carried
//     capability — inbound that carrier is caller-controlled — so this hop is
//     the only party that can supply it.
//
// Stamped only where an admission actually named one, which is only where the
// authority admitted the request. It is NOT stamped on an allow decision the way
// resourceConfinementHeader is, because ext_authz does not consult the
// entitlement authority and an empty value here would be a claim this process
// cannot make.
//
// A declared module route's bearer-less arm stamps NO value: a caller's is
// stripped like any other, and the upstream verifies the operation context
// itself. That arm admits on the caller's installation, which is not consent on
// the target's side, so no header stating it could be read correctly here.
const installationConfinementHeader = "x-codefly-installation-id"

// solutionIdentityHeader and solutionPublisherHeader are the headers accounts
// reads to decide which registered solution a Work Context mint is for. This
// gateway stamps NEITHER — the credential it proved them from is deleted — and
// they exist here for exactly one purpose: to be stripped, under the spelling
// accounts actually reads.
//
// They MUST stay byte-identical to accounts'
// `connect_auth_interceptor.go` constants, lowercased. `http.Header.Del`
// canonicalises its argument, so a near-miss spelling deletes a header nobody
// sends and silently leaves the real one in place: the strip reports no error
// and the hole is invisible. `TestSolutionIdentityHeadersAreStripped` is what
// holds the spelling, by asserting on the value the upstream receives.
const (
	solutionIdentityHeader  = "x-codefly-solution-id"
	solutionPublisherHeader = "x-codefly-solution-publisher"
)

// httpError writes a plain-text error response. Bodies are short,
// machine-readable errors — no leaking of implementation details.
func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg)
}

// MustURL parses a url.URL or panics; used in wire-up only.
func MustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(fmt.Sprintf("gateway: invalid upstream %q: %v", s, err))
	}
	return u
}
