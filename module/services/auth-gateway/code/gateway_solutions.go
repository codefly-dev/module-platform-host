package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	stdpath "path"
	"regexp"
	"strings"

	accountsv1 "auth-gateway/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/module-platform-host/module/frontendpayload"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	"google.golang.org/grpc/metadata"
)

// Solution routing reads the durable declared registry. Every authenticated
// request uses the ordinary identity pipeline and per-viewer admission.

const solutionPrefix = "/solutions/"

const frontendVersionHeader = "X-Codefly-Frontend-Version"

var frontendVersionPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

const (
	solutionServicePrefix = "solution:"
	// solutionRegistrySegment serves the internal read-only snapshot.
	solutionRegistrySegment = "_registry"
)

// solutionRouteAudience is the audience a capability presented to a solution route
// must name: the host's `solution:<binding-id>` vocabulary entry for the binding
// that route resolved to.
//
// The BINDING, not the alias. An alias is deliberately reusable, so an audience
// keyed on it would let a replacement binding under the same route be addressed as
// its predecessor — the same reuse hole the artifact-approval authority and the
// boundary derivation both had to close.
//
// An empty binding id yields an empty expectation, which means "do not compare".
// That case is unreachable from here: a record with no declaration is refused
// before this, and a routable resolution always carries a binding. It is written
// this way rather than defended with a panic because the surrounding refusals are
// the real guarantee, and a nil-safe accessor beside them is not a second one.
func solutionRouteAudience(bindingID string) string {
	if bindingID == "" {
		return ""
	}
	return solutionAudiencePrefix + bindingID
}

// solutionAudiencePrefix mirrors business.SolutionAudiencePrefix in accounts. The
// gateway cannot import it — separate Go modules — so the two are pinned to each
// other by a test rather than left to agree by eye.
const solutionAudiencePrefix = "solution:"

// solutionIDPattern mirrors the identity rule the registry validates: one
// lowercase segment usable as a path element and a routing key.
var solutionIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?$`)

// handleSolutionRequest serves the `/solutions/*` surface. It returns true when
// it has handled the request (the caller must then return). Any other path is
// left to the static route matcher.
func (g *Gateway) handleSolutionRequest(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, solutionPrefix) {
		return false
	}
	rest := strings.TrimPrefix(r.URL.Path, solutionPrefix)

	switch rest {
	case solutionRegistrySegment:
		g.handleSolutionRegistrySnapshot(w, r)
		return true
	}

	// The per-viewer control segments dispatch from their own file, so that what
	// remains BELOW in this one is the proxy decision alone — registered, active,
	// authenticated, routed — with no reference to any tenant's installations. That
	// separation is load-bearing: route and page exposure stays deployment-wide
	// while the projections do not, and module/tools' boundary test reads this file
	// to hold the first half of that (SOLUTION_REGISTRATION.md §4).
	if g.handleSolutionViewerSegment(w, r, rest) {
		return true
	}

	id, path, _ := strings.Cut(rest, "/")
	if !solutionIDPattern.MatchString(id) {
		httpError(w, http.StatusNotFound, "solution not specified")
		return true
	}
	// ONE resolution, carried from here to the forward. Admission is decided on
	// routing.TargetID and traffic goes to routing.Upstream, and both are read
	// from the same record in the same lookup — see solutionRouting. A second
	// read further down this handler is what let a replacement binding be
	// admitted on its own installation while the bearer went to its
	// predecessor's address.
	surface := solutionSurface
	if publicPath, public := solutionPublicUpstreamPath(r.Method, path); public && publicPath != protectedResourceMetadataPath {
		surface = frontendSurface
		if r.Header.Get(frontendVersionHeader) != "" && strings.HasPrefix(publicPath, "/assets/") {
			surface = retainedFrontendSurface
		}
	}
	routing, resolution := g.solutions.resolveRoutingOfKind(r.Context(), id, surface)
	switch resolution {
	case solutionUnregistered:
		httpError(w, http.StatusBadGateway, "solution not registered")
		return true
	case solutionNotActive:
		// Registered but not serving: a half is absent, the
		// halves disagree on a contract version, or delivery withdrew it. This is
		// deliberately not the "not registered" answer — the distinction is what
		// tells an operator whether to look for a missing deployment or a
		// misbehaving one.
		httpError(w, http.StatusServiceUnavailable, "solution registration not active")
		return true
	case solutionWrongKind:
		// No declaration admits this record on the requested surface. This is
		// a final refusal, independent of the record's availability status.
		w.Header().Set(solutionEntitlementRefusalHeader, refusalNotEntitled)
		httpError(w, http.StatusForbidden, "solution is not declared on this host")
		return true
	case solutionRegistryUnavailable:
		// No snapshot has ever loaded, so this replica cannot tell an
		// unregistered solution from a registered one. Fail closed and say so.
		httpError(w, http.StatusServiceUnavailable, "solution registry unavailable")
		return true
	case solutionRegistryStale:
		// A snapshot loaded, and the registry has not confirmed it within the
		// revocation lease: a withdrawal applied since would be invisible here,
		// so nothing is routed on it.
		httpError(w, http.StatusServiceUnavailable, "solution registry snapshot is stale")
		return true
	}

	// THE ROUTE IS RESOLVED, SO THE AUDIENCE IS KNOWN: a capability presented to
	// this route must name THIS binding. Derived from the same carried resolution
	// that chose the upstream, so the token cannot be judged against one binding
	// while traffic goes to another's address.
	//
	// This is what makes A-for-B a 403-with-the-audience-error rather than a
	// forward: a capability minted for `solution:<other-binding>` verified cleanly
	// here before, and only the callee could notice.
	//
	// IT IS NOT AN AUTHORITY CHECK, and the per-viewer installation admission below
	// stays load-bearing. The mint holds a requested audience to the host's closed
	// vocabulary, which makes an audience PLAUSIBLE — but it ties it to the caller
	// only when that caller carries an audience ceiling, and accounts'
	// enforceActorAudience treats an empty ceiling as unrestricted while the actor
	// is nil for every owner-only mint. So a viewer can hold a capability naming a
	// binding it was never installed against, and what refuses the request is the
	// admission call, not this comparison. Deleting that admission because "the
	// audience already covers it" would remove the only check that does.
	presented, rejected := g.verifiedWorkContext(w, r, solutionRouteAudience(routing.BindingID))
	if rejected {
		return true
	}

	// A solution's static Module-Federation surface — the MF manifest, remote
	// entry, and JS chunks under /assets, plus the public /.well-known documents —
	// is fetched by the browser's module loader with no bearer, exactly as the
	// solution origin itself serves it (open, permissive CORS). Auth-gating those
	// script/manifest fetches 401s them and makes the remote impossible to load
	// same-origin through the host. Serve the public GET surface unauthenticated,
	// with caller identity still stripped; every other path (the solution's data
	// endpoints, e.g. /example) stays auth-required below. The upstream is sent
	// the same cleaned path the exemption was decided on, so the two can't diverge.
	//
	// Rate-limit budget: this public GET surface carries an IP-keyed, fail-open
	// budget, exactly like every public catalog route — all of which run through
	// rateLimitThenProxy (see the "public" case in Gateway.ServeHTTP). Because the
	// caller identity was just stripped there is no X-Org-Id, so the limiter keys
	// on the client IP; Public is not one of the classes that fail closed (only
	// the authentication/MFA budgets do — see routing_authz_artifact.go), so a
	// limiter-backend outage still lets assets load. At the production budget
	// (1000/min/key) a module loader's handful of chunk fetches is nowhere near
	// the cap, so legitimate same-origin loads are unaffected while an
	// unauthenticated flood of this proxy is still capped. Leaving it on bare
	// proxyTo would make it the one unmetered public proxy in the gateway (#513).
	if publicPath, ok := solutionPublicUpstreamPath(r.Method, path); ok {
		if (routing.FrontendRequiresPreparation || r.Header.Get(frontendVersionHeader) != "") && (publicPath == "/assets" || strings.HasPrefix(publicPath, "/assets/")) {
			g.serveFrontendBundle(w, r, routing, publicPath)
			return true
		}
		if routing.Upstream == nil {
			httpError(w, http.StatusServiceUnavailable, "solution backend is unavailable")
			return true
		}
		if requested := r.Header.Get(frontendVersionHeader); requested != "" && requested != routing.AssetVersion {
			w.Header().Set("Cache-Control", "no-store")
			httpError(w, http.StatusGone, "frontend generation is no longer served")
			return true
		}
		if routing.TargetID == "" {
			// Presence nothing declared. This fetch carries no credential, so
			// there is no VIEWER to ask the authority about — but there is still
			// an installation question with a final answer, and it needs no
			// viewer: a registration no declaration opened a target for cannot
			// have been installed by any organisation, so nobody consented to
			// this host serving its bytes. Until this check, such a record's
			// remote entry and chunks were served same-origin and executed
			// inside the host origin under its own `'self'`, while the
			// authenticated surface beside it refused the same record outright.
			//
			// A verdict (403), not an outage: the record is here, it is active,
			// and it is declared by nothing — no later read changes that.
			httpError(w, http.StatusForbidden, "solution is not declared on this host")
			return true
		}
		entry := &RouteEntry{
			Service:        "solution:" + id,
			UpstreamPath:   publicPath,
			RateLimitClass: edgeRateLimitClassPublic,
		}
		g.servePublicSolution(w, r, entry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if publicPath == protectedResourceMetadataPath {
				serveProtectedResourceMetadata(w, r, g.authz.publicBase, id)
				return
			}
			g.proxyTo(w, r, routing.Upstream, entry)
		}))
		return true
	}

	// Same identity discipline as every protected route: drop caller-supplied
	// identity, run ext_authz, and require a valid credential.
	stripAllIdentityHeaders(r)
	checkResp, err := g.authz.Check(r.Context(), buildCheckRequest(r))
	if refusal, admitted := refusalOf(r.Context(), checkResp, err); !admitted {
		// The discovery challenge rides on a 401 and ONLY on a 401.
		//
		// An MCP client discovers how to authenticate from the 401 itself: the
		// challenge names where the resource describes itself, that document
		// names this host as its authorization server, and the client then runs
		// the authorization-code flow. A 401 without it is a dead end.
		//
		// But `error="invalid_token"` is an assertion about the caller's
		// credential, and RFC 6750 §3 has a client read the challenge on a 403
		// as well as a 401 — so putting it on an answer that is not about the
		// credential tells a client to re-authenticate when re-authenticating
		// cannot help. On the 503 this gateway returns when a revocation store
		// is unavailable, that would mean every refused request triggers a
		// fresh discovery and authorization round against this host's own
		// endpoints, adding load while a dependency is already down.
		//
		// Stamped here rather than before the check, so there is no state to
		// undo on the paths that must not carry it: a check that reached no
		// verdict, a 403, and every served response.
		if refusal.httpStatus == http.StatusUnauthorized {
			stampResourceChallenge(w, id, g.authz.publicBase)
		}
		httpError(w, refusal.httpStatus, refusal.reason)
		return true
	}
	injectHeaders(r, checkResp.GetOkResponse().GetHeaders())

	// AVAILABLE is not INSTALLED. Delivery (or, until the cutover, a
	// registration) makes a solution available on this deployment; an
	// organization installing it and a grant reaching the viewer are what make
	// it usable. Those are three layers and none is inferred from another, so
	// the proxy asks the authority before it forwards anything — including the
	// caller's own bearer, which is the part that matters: without this check a
	// viewer in any organization reached the data endpoints of every solution
	// the deployment runs, and the solution received a real bearer for them.
	//
	// It is deliberately AFTER ext_authz. The identity this is decided on must
	// be the verified one, and during an impersonation it must be the
	// impersonated viewer — the subject accounts authorizes against — rather
	// than the administrator acting. Both come from what the check just stamped.
	//
	// The public GET surface above is not gated PER VIEWER and cannot be: it is
	// fetched by the browser's module loader with no credential, so there is no
	// viewer to ask about. What it serves is the solution's own static
	// Module-Federation bytes, which carry no tenant data; the authenticated
	// surface below is where an organization's admission is enforced.
	//
	// It is not declaration-blind, though, and the two were conflated for as
	// long as "there is no viewer" was treated as "nothing can be checked". A
	// record nothing declared is refused above, because that answer needs no
	// viewer.
	org := r.Header.Get("X-Org-Id")
	viewer := effectiveViewer(r)
	if org == "" || viewer == "" {
		// Authenticated, but the session names no organization. There is no
		// org-scoped admission to read, so this is refused rather than routed —
		// the same answer, for the same reason, as the entitlement listing.
		w.Header().Set(solutionEntitlementRefusalHeader, refusalNoOrganization)
		httpError(w, http.StatusForbidden, "no organization in this session")
		return true
	}
	// Proxy to the solution. Neither the caller's cookie nor their session
	// travels with it: the solution receives the stamped identity headers and a
	// credential addressed to it alone (forwardUpstreamCredential, below).
	//
	// Route through rateLimitThenProxy, not proxyTo directly: an authenticated
	// solution data endpoint must consume the same per-org budget as an equivalent
	// catalog route (e.g. /v1/users), otherwise /solutions/<id>/* would be an
	// unmetered proxy an authenticated caller could flood past the org budget.
	//
	// Budget class and failure mode are chosen to match that equivalent catalog
	// data route, not left to the zero value. A solution data endpoint is the
	// StandardRead/StandardWrite tier (read vs write by method, as the catalog
	// classes its own routes), keyed on the injected X-Org-Id. It deliberately
	// fails OPEN on a limiter-backend outage: the gateway's class policy fails
	// closed only for the authentication and MFA budgets (see the class-derived
	// rateLimitBackendFailClosed in routing_authz_artifact.go), so a data route
	// that failed closed here would 503 authenticated traffic on every Redis blip
	// — stricter than any /v1/* catalog data route and inconsistent with policy.
	// Same fix as the federated-module half (#512).
	class := edgeRateLimitClassStandardRead
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		class = edgeRateLimitClassStandardWrite
	}
	entry := &RouteEntry{
		Service:        "solution:" + id,
		UpstreamPath:   solutionUpstreamPath(id, path),
		Protected:      true,
		RateLimitClass: class,
	}
	// Metered FIRST, and the admission check runs inside the budget.
	//
	// The authority call is the expensive part of this path — up to one
	// scope-tree read per entitlement page, per request — and it costs the same
	// whether the request is forwarded, refused as not entitled, or abandoned
	// because accounts is down. Admitting before metering therefore left an
	// authenticated caller an unmetered way to spend that cost: ask about a
	// solution it is not entitled to, as fast as it likes, and every refusal was
	// free. The entitlement LISTING already wrapped its work this way; the proxy
	// did not.
	g.rateLimitThenServe(w, r, entry, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Gate the route itself, including a pre-existing Work Context
		// and a delivery with no principal to exchange credentials for.
		if !g.allowLegacySolution(w, r.Context(), id, r.Header.Values("Authorization")) {
			return
		}
		// A bearer for an ordinary tenant must not open a route for a
		// capability sealed to another tenant's protected installation.
		if g.solutionApps && len(r.Header.Values(carrier.HeaderName)) != 0 &&
			(len(r.Header.Values(carrier.HeaderName)) != 1 || presented == nil || presented.TenantID() != org) {
			appError(w, http.StatusForbidden)
			return
		}
		admission, installation := g.admitViewerSolutionInstallation(r.Context(), org, viewer, verifiedSession(r), routing)
		switch admission {
		case viewerSolutionNotEntitled:
			// A verdict on this organization's admission, named so a client can
			// tell it from an ext_authz denial on the credential: one is fixed by
			// installing and granting, the other by signing in again.
			w.Header().Set(solutionEntitlementRefusalHeader, refusalNotEntitled)
			httpError(w, http.StatusForbidden, "solution is not installed for this organization")
			return
		case viewerSolutionUndecidable:
			// The authority could not be asked. 503 and nothing forwarded:
			// routing would serve a solution nobody has confirmed is installed,
			// and 403 would tell an operator the grant is missing when accounts
			// is simply down.
			httpError(w, http.StatusServiceUnavailable, "solution entitlement authority unavailable")
			return
		}
		// WHICH INSTALLATION admitted this viewer, forwarded to the runtime.
		//
		// A solution's runtime cannot mint anything for a composed module without
		// it: the host requires every mint to name an installation, an
		// organization is not an installation — one org may hold several — and the
		// runtime deliberately will NOT read one out of a capability a caller
		// carried, because inbound that carrier is caller-controlled. So the only
		// party that can supply it is the hop that just resolved the consent, and
		// until this it was supplied by nobody: a runtime asking for a module
		// refused before it reached the mint.
		//
		// Gateway-owned like the identity projection beside it, and on
		// untrustedAuthHeaders, so a caller's own value is replaced rather than
		// forwarded.
		if installation != "" {
			r.Header.Set(installationConfinementHeader, installation)
		}
		// The person's session stops here: the solution is handed a credential
		// addressed to it alone, or none.
		if !g.forwardUpstreamCredential(w, r, routing) {
			return
		}
		// The destination is the one this request's single resolution named, and
		// the one whose identity the authority just admitted.
		g.proxyTo(w, r, routing.Upstream, entry)
	}))
	return true
}

// Public bundles and discovery carry no installation authority. A browser
// fetching a shared chunk anonymously cannot identify an installation.
// Preserve the existing public IP budget and strip every credential.
func (g *Gateway) servePublicSolution(w http.ResponseWriter, r *http.Request, entry *RouteEntry, next http.Handler) {
	stripAllIdentityHeaders(r)
	removePersonsSessionCredential(r.Header)
	if g.solutionApps {
		r.Header.Del(carrier.HeaderName)
		r.Header.Del(appActorHeader)
	}
	g.rateLimitThenServe(w, r, entry, next)
}

// forwardUpstreamCredential replaces the caller's credential, on a request
// about to be forwarded to a solution, with one that solution alone can use,
// and reports whether the request goes on. It is SP-GW-07's positive half.
//
// Whatever the caller presented is a credential for more than this solution: a
// session reaches the whole host, an API key does for as long as the key
// lasts, and a token bound to this solution's resource is still admitted at
// the delegation mint. A solution that received any of them could act with it
// elsewhere, so none is ever forwarded. What travels instead is a Work Context
// at this solution: the authority's Issue, addressed to the principal the
// solution's applied manifest declares, short lived, and refused everywhere
// else (this edge refuses it at another solution's route by its audience, and
// it is no access token at the host's API). Like the hop's browser path,
// workContextAttested asks the authority on every exchange so a revoked
// grant takes effect on the next request.
//
// One mint, three credentials, each presented to the authority as itself,
// which verifies it and decides:
//   - a person's session, and the Work Context carries what the person holds
//     at the solution;
//   - an API key, which the authority validates as its issuer, and the Work
//     Context carries the key's scopes within what its owner holds;
//   - a resource-bound token, whose confinement the authority reads from the
//     token's own signed audience, and it issues only at the solution that
//     resource names.
//
// The gateway states nothing about who the caller is. The one thing it adds,
// under its own credential, is the installation its entitlement check admitted
// a resource-bound token under (attestedAdmission): that is this perimeter's
// decision and is in no credential.
//
// Two requests carry something else, and in neither does the caller's
// credential travel:
//   - a caller that presented its own Work Context, which this edge already
//     held to this route's audience, keeps it, and nothing is minted over it;
//   - a solution whose delivery declares no authority principal has no
//     audience a credential could name: it is handed who the caller is (the
//     identity ext_authz stamped) and no credential, whatever was presented.
//     Its readiness reports it (accounts, SolutionReadiness).
//
// The authority's refusal is the request's: a person who holds nothing at the
// solution, a key whose scopes hold nothing there, or a credential that acts
// for someone else (an impersonation) is refused by the authority's reason
// and nothing is forwarded. So is a gateway that cannot mint: the caller's
// credential is never the fallback.
func (g *Gateway) forwardUpstreamCredential(w http.ResponseWriter, r *http.Request, routing *solutionRouting) bool {
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	removePersonsSessionCredential(r.Header)
	if r.Header.Get(carrier.HeaderName) != "" || routing.Principal == "" {
		return true
	}
	if g.personContexts == nil || bearer == "" {
		httpError(w, http.StatusServiceUnavailable, "no credential can be issued for this solution")
		return false
	}
	var attested metadata.MD
	if r.Header.Get(resourceConfinementHeader) != "" {
		if attested = g.attestedAdmission(r); attested == nil {
			httpError(w, http.StatusServiceUnavailable, "no credential can be issued for this solution")
			return false
		}
	}
	token, err := g.personContexts.workContextAttested(r.Context(), bearer, routing.Principal, "", attested)
	if err != nil {
		httpStatus, _, reason := personContextRefusal(r.Context(), err, routing.Alias)
		httpError(w, httpStatus, reason)
		return false
	}
	r.Header.Set(carrier.HeaderName, token)
	return true
}

// attestedAdmission is the one fact about a resource-bound token's request
// that no credential carries and only this perimeter decided: the installation
// its entitlement check admitted the request under. It travels to the
// authority's Issue under the gateway's own credential, beside the token
// itself. It names nobody: accounts reads who is calling, the organization and
// the resource from the token it verifies. nil when this gateway holds no
// credential of its own to attest anything under.
func (g *Gateway) attestedAdmission(r *http.Request) metadata.MD {
	if g.authz == nil || g.authz.gatewayToken == "" {
		return nil
	}
	attested := metadata.Pairs("x-codefly-gateway-token", g.authz.gatewayToken)
	if installation := r.Header.Get(installationConfinementHeader); installation != "" {
		attested.Set(installationConfinementHeader, installation)
	}
	return attested
}

// solutionPublicPrefixes are the path segments a solution serves openly: its
// static Module-Federation assets (/assets/*) and public capability/discovery
// documents (/.well-known/*). These carry no user data, so the gateway exempts
// unauthenticated reads of them — matching the solution origin, which already
// serves them without a bearer.
var solutionPublicPrefixes = []string{"assets", ".well-known"}

// solutionPublicUpstreamPath reports whether a solution sub-path (the suffix
// after /solutions/{id}/, with no leading slash) is part of the solution's
// public, unauthenticated read surface, and returns the canonical upstream path
// to forward. Both the decision and the returned path are derived from the
// cleaned path: deciding on the clean prevents a traversal suffix like
// `assets/../example` from borrowing the /assets exemption to reach an
// authenticated endpoint, and forwarding that same clean prevents an upstream
// that resolves the raw path differently from being handed a path the gateway
// never classified as public.
func solutionPublicUpstreamPath(method, subPath string) (string, bool) {
	if method != http.MethodGet && method != http.MethodHead {
		return "", false
	}
	clean := stdpath.Clean("/" + subPath)
	for _, prefix := range solutionPublicPrefixes {
		if clean == "/"+prefix || strings.HasPrefix(clean, "/"+prefix+"/") {
			return clean, true
		}
	}
	return "", false
}

// solutionRegistryProjection is what the gateway publishes about the registry.
// It is a deliberate projection, not the record: a resolved address stays inside
// this process, because the only component that routes to it is this one.
type solutionRegistryProjection struct {
	Revision  int64                            `json:"revision"`
	Solutions []solutionRegistrationProjection `json:"solutions"`
}

// frontendAssetVersion is an opaque cache identity for one applied generation.
// It is not authority: both the page read and the gateway compare it against
// admitted current or retained history. A rollback gets a new identity, as does alias reuse.
func frontendAssetVersion(record *accountsv1.SolutionRegistration) string {
	declared := record.GetDeclared()
	if declared == nil {
		return ""
	}
	return frontendpayload.AssetVersion(declared.GetBindingId(), declared.GetTargetId(), declared.GetGeneration(), declared.GetRelease())
}

type solutionRegistrationProjection struct {
	AssetVersion string `json:"assetVersion,omitempty"`
	Kind         string `json:"kind,omitempty"`
	ID           string `json:"id"`
	Publisher    string `json:"publisher"`
	Revision     int64  `json:"revision"`
	Status       string `json:"status"`
	// TargetID is the immutable solution target this record is declared under —
	// the identity an installation names, and therefore the key a consumer joins
	// its entitlements against. Empty for a record nothing declared, which no
	// entitlement can ever match.
	//
	// It is published because the alternative is what was here before: the
	// consumer joined on `id`, the route alias, which a later binding may claim —
	// so a replacement solution inherited the predecessor's menu entry and its
	// team exposure. The alias stays in the projection because it is what a URL
	// is built from; it is no longer what anything is authorised by.
	TargetID string `json:"targetId,omitempty"`
	// Manifest is the document the frontend renders the solution's page from:
	// the frontend block of the applied presence plus the host's own constants
	// (solutionManifest). Absent until the presence declares one.
	Manifest *string `json:"manifest,omitempty"`
	// Reaches are the aliases of the modules this record's applied manifest
	// declares it consumes on a person's session. A statement, never a grant:
	// the frontend joins each to an installation (the viewer's own
	// entitlement, or the organization's composition installation) before a
	// page is told one to act in.
	Reaches []string `json:"reaches,omitempty"`
	// BoundReaches are the Reaches the record consumes through a binding of
	// its own (moduleReach.Bound): each call there carries the person's role
	// at this record, cut to the binding, so the frontend joins such a module
	// to its composition installation whether or not the module declares
	// roles of its own.
	BoundReaches []string `json:"boundReaches,omitempty"`
	// Refusal is why this replica dropped the record's applied manifest, as a
	// class only: the full reason is in the gateway's log, because it can quote
	// what the manifest carries, an address among it. The registration stays
	// declared and nothing routes on it until a readable generation is applied.
	Refusal string `json:"refusal,omitempty"`
}

// handleSolutionRegistrySnapshot serves this replica's view of the registry to
// the frontend (which rebuilds its own cache from it) and to an operator. It
// answers 503 rather than an empty list when no snapshot has ever loaded, so
// "nothing is registered" is never confused with "this replica cannot see the
// registry".
func (g *Gateway) handleSolutionRegistrySnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if g.authz == nil || !g.authz.acceptsInternalToken(r.Header.Get("X-Codefly-Internal-Token")) {
		httpError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	records, revision, loaded, refusals, reaches := g.solutions.snapshot()
	if !loaded {
		httpError(w, http.StatusServiceUnavailable, "solution registry unavailable")
		return
	}
	out := solutionRegistryProjection{
		Revision:  revision,
		Solutions: make([]solutionRegistrationProjection, 0, len(records)),
	}
	for _, record := range records {
		projection := solutionRegistrationProjection{
			ID:           record.GetSolutionId(),
			Publisher:    record.GetPublisher(),
			Revision:     record.GetRevision(),
			Status:       solutionRegistryStatusLabel(record),
			TargetID:     record.GetDeclared().GetTargetId(),
			Reaches:      reaches[record.GetSolutionId()].Aliases,
			BoundReaches: reaches[record.GetSolutionId()].Bound,
		}
		switch {
		case declaredModuleKind(record):
			projection.Kind = "module"
		case declaredSolutionKind(record):
			projection.Kind = "solution"
		}
		if manifest, ok := solutionManifest(record, g.solutions.frontendPrepared(record)); ok {
			projection.Manifest = &manifest
			projection.AssetVersion = frontendAssetVersion(record)
		}
		if refusal, ok := refusals[record.GetSolutionId()]; ok {
			projection.Refusal = fmt.Sprintf("generation %d: %s", refusal.Generation, refusal.Class)
		}
		out.Solutions = append(out.Solutions, projection)
	}
	writeSolutionJSON(w, http.StatusOK, out)
}

func writeSolutionJSON(w http.ResponseWriter, code int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "encode failed")
		return
	}
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// isForbiddenUpstreamHost blocks upstream hosts that are credential-theft SSRF
// sinks: the unspecified address, link-local addresses (which cover the
// 169.254.169.254 cloud metadata IP), and the well-known metadata hostname.
// Loopback is intentionally NOT blocked (see caller).
func isForbiddenUpstreamHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "metadata.google.internal" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsUnspecified() ||
			ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast()
	}
	return false
}

// confineResourceMintToItsConsumer is the second half of the resource
// confinement, and the half that makes it a confinement to a CONSUMER rather
// than only to a route.
//
// ext_authz admits a resource-bound credential at exactly one host route — the
// delegation mint — and stamps the resource it is bound to. That alone bounds
// WHERE the credential may act. This bounds WHAT it may act for: the solution
// the resource names must be one this organization installed and this viewer was
// granted, which is the same question, asked through the same authority, as the
// one every proxied request to that solution already passes.
//
// Three refusals, deliberately distinguished:
//
//   - A resource this host would not have minted resolves to no solution. 401:
//     the credential is not one of ours, and a client answers by re-authorizing.
//   - A solution whose registration resolves to nothing, or to a target the
//     viewer holds no grant for, is 403. It is a verdict about this person and
//     this consumer, and no re-authorization changes it.
//   - An authority that could not be asked is 503, never an admission. A mint is
//     a capability; issuing one on "I could not check" is the failure mode this
//     whole finding is about.
//
// It runs on the HTTP gateway path, after the identity projection, because that
// is where the registry and the entitlement authority live. A deployment driving
// ext_authz from Envoy gets the route confinement and the carried resource but
// not this check, which is stated here rather than assumed away: the asymmetry
// is the same one the gateway credential already has (see ExtAuthz.allow), and
// closing it means giving the ext_authz server its own registry client.
func (g *Gateway) confineResourceMintToItsConsumer(w http.ResponseWriter, r *http.Request) bool {
	resource := r.Header.Get(resourceConfinementHeader)
	if resource == "" || !isWorkContextMintPath(r.URL.Path) {
		return true
	}
	solutionID, ok := solutionIDFromResource(resource, g.authz.publicBase)
	if !ok {
		httpError(w, http.StatusUnauthorized,
			"the token presented names no resource this host issues")
		return false
	}
	if !g.allowLegacySolution(w, r.Context(), solutionID, r.Header.Values("Authorization")) {
		return false
	}
	routing, resolution := g.solutions.resolveRouting(r.Context(), solutionID)
	switch resolution {
	case solutionRoutable:
		// Resolved to one declared binding. Admission below.
	case solutionRegistryUnavailable, solutionRegistryStale:
		// Undecidable, and a mint is never issued on an unanswered question.
		httpError(w, http.StatusServiceUnavailable,
			"the solution registry could not be read, so this token's consumer "+
				"could not be identified")
		return false
	default:
		// Unregistered, withdrawn, or the wrong surface: a verdict.
		httpError(w, http.StatusForbidden,
			"the consumer this token was issued for is not available here")
		return false
	}
	org := r.Header.Get("X-Org-Id")
	viewer := r.Header.Get("X-User-Id")
	admission, installation := g.admitViewerSolutionInstallation(r.Context(), org, viewer, verifiedSession(r), routing)
	switch admission {
	case viewerSolutionAdmitted:
		if installation == "" {
			// Admitted with no installation named. Nothing produces this — the
			// admission comes FROM a matched entitlement, which carries one — so
			// it is an authority that broke its contract, and a mint is not
			// issued on a ceiling nobody can be held to. The alternative is a
			// confined mint accounts would judge against no consumer at all,
			// which is the unconfined mint this whole half closes.
			httpError(w, http.StatusServiceUnavailable,
				"the authority that decides this consumer's installation named none")
			return false
		}
		// The consent this mint is held to. Accounts resolves this installation's
		// declared audiences and its agent's standing grants and refuses anything
		// outside them (StartTask), so the ceiling is the one an administrator
		// actually consented to rather than the viewer's whole authority.
		//
		// Set AFTER stripAllIdentityHeaders and the identity projection, like the
		// projection itself: the name is on untrustedAuthHeaders, so whatever a
		// caller sent under it is already gone.
		r.Header.Set(installationConfinementHeader, installation)
		return true
	case viewerSolutionNotEntitled:
		httpError(w, http.StatusForbidden,
			"this organization has not installed the consumer this token was issued for, "+
				"or you hold no grant that reaches it")
		return false
	default:
		httpError(w, http.StatusServiceUnavailable,
			"the authority that decides this consumer's installation could not be reached")
		return false
	}
}
