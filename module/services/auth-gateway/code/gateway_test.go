package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// fakeUpstream captures the headers an upstream would see after the
// gateway forwards the request.
type fakeUpstream struct {
	// calls counts the requests that reached this upstream.
	calls       int
	lastHeaders http.Header
	lastPath    string
	lastMethod  string
	lastBody    string
	statusCode  int
	body        string
	// responseHeaders let a test give the upstream its own answer about
	// cross-origin access, which is what accounts' generated CORS handler does.
	responseHeaders http.Header
}

func (f *fakeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls++
	f.lastHeaders = r.Header.Clone()
	f.lastPath = r.URL.Path
	f.lastMethod = r.Method
	if body, err := io.ReadAll(r.Body); err == nil {
		f.lastBody = string(body)
	}
	for key, values := range f.responseHeaders {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	code := f.statusCode
	if code == 0 {
		code = 200
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, f.body)
}

// testRouteEntries returns a minimal set of RouteEntry for testing.
func testRouteEntries() []*RouteEntry {
	return []*RouteEntry{
		// Public auth routes
		{Service: "accounts", Method: "POST", Path: "/v1/auth/authenticate", Protected: false},
		{Service: "accounts", Method: "POST", Path: "/v1/auth/refresh", Protected: false},
		{Service: "accounts", Method: "POST", Path: "/v1/auth/logout", Protected: false},
		{Service: "accounts", Method: "GET", Path: "/v1/auth/.well-known/jwks.json", Protected: false},
		// MFA pending (treated as protected for gateway purposes)
		{Service: "accounts", Method: "POST", Path: "/v1/mfa/totp/verify", Protected: true},
		// Protected routes
		{Service: "accounts", Method: "GET", Path: "/v1/users", Protected: true},
		{Service: "accounts", Method: "GET", Path: "/v1/users/{uuid}", Protected: true},
		{Service: "accounts", Method: "GET", Path: "/v1/users/self", Protected: true},
		{Service: "accounts", Method: "POST", Path: "/v1/users", Protected: true},
		{Service: "accounts", Method: "DELETE", Path: "/v1/users/{uuid}", Protected: true},
		{Service: "accounts", Method: "POST", Path: "/v1/users/{user_uuid}/identities", Protected: true},
		{Service: "accounts", Method: "GET", Path: "/v1/users/{user_uuid}/identities", Protected: true},
		{Service: "accounts", Method: "DELETE", Path: "/v1/mfa/devices/{id}", Protected: true},
		{Service: "accounts", Method: "GET", Path: "/v1/version", Protected: false},
		// Billing webhook (public)
		{Service: "accounts", Method: "POST", Path: "/v1/billing/webhook", Protected: false},
		// Resend delivery webhook (public, signed by Svix)
		{Service: "accounts", Method: "POST", Path: "/v1/email/webhook/resend", Protected: false},
		// GitHub push/installation webhooks (public, signed with X-Hub-Signature-256)
		{Service: "accounts", Method: "POST", Path: "/v1/datasource/github/webhook/{source_id}", Protected: false, RateLimitClass: edgeRateLimitClassWebhook},
		{Service: "accounts", Method: "POST", Path: "/v1/datasource/github/app/webhook", Protected: false, RateLimitClass: edgeRateLimitClassWebhook},
		// Public status surface (GET, no auth)
		{Service: "accounts", Method: "GET", Path: "/v1/status", Protected: false},
		// The Work Context mint. It carries a Procedure because that is what
		// decides whether a solution's registration credential means anything on
		// a request (issue #1015).
		{
			Service:   "accounts",
			Method:    "POST",
			Path:      "/saas.accounts.v1.WorkContextService/StartTask",
			Procedure: "/saas.accounts.v1.WorkContextService/StartTask",
			Protected: true,
		},
		// Health checks
		{Service: "self", Method: "GET", Path: "/health", Protected: false},
		{Service: "self", Method: "GET", Path: "/healthz", Protected: false},
		{Service: "self", Method: "GET", Path: "/ready", Protected: false},
	}
}

// testRegistrationKey is the harness's signing key, published so the solution
// registration helpers can mint the credential the gateway now requires.
var testRegistrationKey ed25519.PrivateKey

func newGatewayHarness(t *testing.T) (*Gateway, *fakeUpstream, *fakeUpstream, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	testRegistrationKey = priv
	require.NoError(t, err)

	authz := &ExtAuthz{
		keys: staticAccessKeys(pub),
		// Resolved the way production resolves it, so a test that pins
		// APP_BASE_URL exercises the real issuer rather than a constant the
		// harness chose. Both halves: what is minted now, and the legacy literal
		// still accepted while tokens carrying it are unexpired.
		issuer: gatewayTokenIssuer(),
		// Resolved the same way production resolves it, from the same
		// APP_BASE_URL the test sets — not a constant, so the harness exercises
		// the real resolution rather than agreeing with itself.
		publicBase:      publicBaseURL(),
		acceptedIssuers: gatewayAcceptedIssuers(),
		audience:        "saas-starter",
		internalToken:   "test-internal-token",
		gatewayToken:    "test-gateway-token",
		revoker:         noopRevoker{},
	}

	apiFake := &fakeUpstream{body: "api-response"}
	// This registry fixture has ordinary installations. Answer the private
	// check separately so it cannot count as a forwarded product API call.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/solution-apps" {
			apiFake.ServeHTTP(w, r)
			return
		}
		var q struct{ Kind, Target string }
		if r.Method != http.MethodPost || r.Header.Get(appActorHeader) != "gateway-workload" ||
			json.NewDecoder(r.Body).Decode(&q) != nil || q.Kind != "check-legacy" || q.Target == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeSolutionJSON(w, http.StatusOK, map[string]bool{"protected": false})
	}))
	t.Cleanup(apiSrv.Close)

	frontendFake := &fakeUpstream{body: "frontend-response"}
	frontendSrv := httptest.NewServer(frontendFake)
	t.Cleanup(frontendSrv.Close)

	apiURL, _ := url.Parse(apiSrv.URL)
	frontendURL, _ := url.Parse(frontendSrv.URL)

	matcher := NewRouteMatcher(testRouteEntries(), nil)
	upstreams := map[string]*url.URL{
		"accounts": apiURL,
		"frontend": frontendURL,
	}

	solutions := newFakeSolutionRegistry()
	gateway := NewGateway(
		authz,
		matcher,
		upstreams,
		nil,
		solutions,
		newFakeClientRegistry(),
	)
	// The solution proxy consults the entitlement authority before it forwards
	// anything, so a harness with none would answer 503 to every solution test.
	// This stands in for an organization that installed everything the registry
	// holds; a test about admission substitutes a narrower one.
	gateway.solutionEntitlements = &installedEverythingRegistered{registry: solutions}
	gateway.personContexts = &hopRole{issuer: &issuerFake{}, credential: func() (string, error) { return "gateway-workload", nil }}

	return gateway, apiFake, frontendFake, priv
}

func authenticateFrontendOrigin(req *http.Request, origin string) {
	req.Header.Set("X-Codefly-Internal-Token", "test-internal-token")
	req.Header.Set("X-Codefly-Public-Origin", origin)
}

func signValidToken(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	c := accessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "saas-starter",
			Subject:   uuid.Must(uuid.NewV7()).String(),
			Audience:  jwt.ClaimStrings{"saas-starter"},
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now().Add(-time.Second)),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute)),
			ID:        "jti",
		},
		OrgID:        uuid.Must(uuid.NewV7()).String(),
		OrgRole:      "admin",
		PlatformRole: "super_admin",
		SessionID:    uuid.Must(uuid.NewV7()).String(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	// accounts stamps kid on every access token it mints; so must the tokens
	// the gateway suite runs against, or these tests only ever cover the
	// single-key compatibility branch.
	token.Header["kid"] = accessKeyID(priv.Public().(ed25519.PublicKey))
	signed, err := token.SignedString(priv)
	require.NoError(t, err)
	return signed
}

// ============================================================================
// Public routes — no auth required
// ============================================================================

func TestGateway_PublicAuthPath_NoToken_Forwarded(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	authenticateFrontendOrigin(req, "http://localhost:54321")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, 200, w.Code)
	require.Equal(t, "api-response", w.Body.String())
	require.Equal(t, "/v1/auth/authenticate", apiFake.lastPath)
	// Public path: no x-user-id header should be present
	require.Equal(t, "", apiFake.lastHeaders.Get("x-user-id"))
	require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get("x-codefly-gateway-token"))
	require.Equal(t, "http://localhost:54321", apiFake.lastHeaders.Get("x-codefly-public-origin"))
}

// GitHub signs a delivery over its exact body and carries the signature and the
// delivery identity in its own headers. The receivers in accounts verify both,
// so the gateway's whole job is to reach them without a bearer and without
// touching either: a rewritten body or a dropped header is a delivery that can
// never verify.
//
// Exercised in the shape GitHub actually sends — no bearer, no Origin, and no
// X-Codefly-Internal-Token. The first cut of this test called
// authenticateFrontendOrigin, which supplies the frontend proxy's internal token:
// a credential GitHub does not have. That test passes just as well on a gateway
// that has come to require a trusted origin on these paths, while every real
// delivery is refused — so it could not catch the one regression it exists for.
func TestGateway_GitHubWebhooks_ForwardedUnauthenticatedWithSignature(t *testing.T) {
	for _, path := range []string{
		"/v1/datasource/github/app/webhook",
		"/v1/datasource/github/webhook/0192f1c2-7d3e-7000-8000-000000000001",
	} {
		t.Run(path, func(t *testing.T) {
			gw, apiFake, _, _ := newGatewayHarness(t)
			body := `{"ref":"refs/heads/main","installation":{"id":1}}`
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("User-Agent", "GitHub-Hookshot/044aadd")
			req.Header.Set("X-Hub-Signature-256", "sha256=00")
			req.Header.Set("X-GitHub-Delivery", "delivery-1")
			req.Header.Set("X-GitHub-Event", "push")
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, path, apiFake.lastPath)
			require.Equal(t, body, apiFake.lastBody)
			require.Equal(t, "sha256=00", apiFake.lastHeaders.Get("X-Hub-Signature-256"))
			require.Equal(t, "delivery-1", apiFake.lastHeaders.Get("X-GitHub-Delivery"))
			require.Equal(t, "push", apiFake.lastHeaders.Get("X-GitHub-Event"))
			require.Empty(t, apiFake.lastHeaders.Get("x-user-id"))
			// Nothing about a tokenless delivery may be read as a verified
			// browser origin: accounts treats that header as proof.
			require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))
		})
	}
}

// A webhook route draws on its own per-client-IP budget, not the anonymous one.
// Both are keyed on the same client IP here, so before RATE_LIMIT_CLASS_WEBHOOK
// was honoured, exhausting the anonymous budget exhausted the deliveries too:
// GitHub delivers every tenant's pushes from one small address pool and retries
// nothing, so an anonymous burst silently cost real deliveries.
func TestGateway_GitHubWebhook_BudgetIsolatedFromAnonymousTraffic(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)
	// effective anonymous budget = limit(1) + burst(max(1/5,1)=1) = 2 per minute.
	gw.rateLimiter = newInProcessRateLimiter(1)

	// Spend the anonymous per-IP budget on an unrelated public route.
	spent := false
	for range 6 {
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/version", nil))
		if w.Code == http.StatusTooManyRequests {
			spent = true
			break
		}
	}
	require.True(t, spent, "anonymous per-IP budget must be exhaustible for this test to mean anything")

	apiFake.lastPath = ""
	req := httptest.NewRequest(http.MethodPost, "/v1/datasource/github/app/webhook", strings.NewReader(`{}`))
	req.Header.Set("X-Hub-Signature-256", "sha256=00")
	req.Header.Set("X-GitHub-Delivery", "delivery-1")
	req.Header.Set("X-GitHub-Event", "push")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, "a delivery must not pay for anonymous traffic on the same IP")
	require.Equal(t, "/v1/datasource/github/app/webhook", apiFake.lastPath)
}

// The public status surface reaches accounts without a session. The product's
// own /status page fetches it from the browser, and it must answer during an
// outage of the very auth path a session would need — so an unauthenticated GET
// is forwarded, carrying no injected identity.
func TestGateway_Status_ForwardedUnauthenticated(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "/v1/status", apiFake.lastPath)
	require.Empty(t, apiFake.lastHeaders.Get("x-user-id"))
	require.Empty(t, apiFake.lastHeaders.Get("x-org-id"))
}

// ============================================================================
// Protected routes — JWT required
// ============================================================================

func TestGateway_ProtectedRoute_NoToken_Denied(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Nil(t, apiFake.lastHeaders, "upstream must NEVER be reached without auth")
}

func TestGateway_ProtectedRoute_ValidJWT_ForwardsWithHeaders(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)

	token := signValidToken(t, priv)
	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, 200, w.Code)
	require.Equal(t, "api-response", w.Body.String())
	require.NotEmpty(t, apiFake.lastHeaders.Get("x-user-id"))
	require.NotEmpty(t, apiFake.lastHeaders.Get("x-org-id"))
	require.Equal(t, "admin", apiFake.lastHeaders.Get("x-org-role"))
	require.Equal(t, "super_admin", apiFake.lastHeaders.Get("x-platform-role"))
	require.NotEmpty(t, apiFake.lastHeaders.Get("x-session-id"))
	require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get("x-codefly-gateway-token"))
}

func TestGateway_StripsCallerIdentityAndTrustCredentials(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	for _, key := range untrustedAuthHeaders {
		req.Header.Set(key, "attacker-value")
	}
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	for _, key := range untrustedAuthHeaders {
		if key == "x-codefly-gateway-token" {
			require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get(key))
			continue
		}
		require.Empty(t, apiFake.lastHeaders.Get(key), "caller-controlled %s must be stripped", key)
	}
}

// accounts serves REST through grpc-gateway, whose default header matcher turns
// an inbound Grpc-Metadata-<name> header into gRPC metadata <name>. So
// Grpc-Metadata-X-User-Id names x-user-id to accounts beside the value this
// gateway stamps, on the same request that carries the gateway credential —
// and stripping by exact name never sees that spelling. Every Grpc-Metadata-*
// header is dropped, whatever its case, on every kind of catalog route.
func TestGateway_StripsGRPCMetadataPrefixedHeaders(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)
	token := signValidToken(t, priv)

	for _, tc := range []struct {
		name, method, path, bearer string
	}{
		{name: "public route without a bearer", method: http.MethodPost, path: "/v1/auth/authenticate"},
		{name: "public route with a bearer", method: http.MethodPost, path: "/v1/auth/authenticate", bearer: token},
		{name: "protected route", method: http.MethodGet, path: "/v1/users", bearer: token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiFake.lastHeaders = nil
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			setGRPCMetadataSpellings(req, "attacker-value")
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, http.StatusOK, w.Code)
			require.NotNil(t, apiFake.lastHeaders, "the request must still be forwarded")
			requireNoGRPCMetadataHeaders(t, apiFake.lastHeaders)
			require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get("X-Codefly-Gateway-Token"),
				"accounts routes still carry the gateway credential")
		})
	}
}

// TestStripAllIdentityHeaders_DropsEveryGRPCMetadataSpelling pins the shared
// strip that the catalog, solution and module proxy paths all run, including
// header keys that bypassed canonicalisation.
func TestStripAllIdentityHeaders_DropsEveryGRPCMetadataSpelling(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	setGRPCMetadataSpellings(req, "attacker-value")
	req.Header.Set("Accept", "application/json")

	stripAllIdentityHeaders(req)

	requireNoGRPCMetadataHeaders(t, req.Header)
	require.Equal(t, "application/json", req.Header.Get("Accept"), "unrelated headers survive")
}

// setGRPCMetadataSpellings sets the Grpc-Metadata- spelling of every identity
// and trust header the gateway strips by exact name, plus non-canonical keys
// (header names are case-insensitive on the wire) and one prefixed name that is
// not an identity header today.
func setGRPCMetadataSpellings(req *http.Request, value string) {
	for _, key := range untrustedAuthHeaders {
		req.Header.Set("Grpc-Metadata-"+key, value)
	}
	req.Header["grpc-metadata-x-user-id"] = []string{value}
	req.Header["GRPC-METADATA-X-ORG-ID"] = []string{value}
	req.Header.Set("Grpc-Metadata-X-Tenant-Hint", value)
}

func requireNoGRPCMetadataHeaders(t *testing.T, headers http.Header) {
	t.Helper()
	for key := range headers {
		require.Falsef(t, strings.HasPrefix(strings.ToLower(key), "grpc-metadata-"),
			"caller-supplied %q must not reach an upstream", key)
	}
}

func TestGateway_TrustsPublicOriginOnlyFromAuthenticatedFrontend(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	req.Header.Set("X-Codefly-Internal-Token", "wrong-token")
	req.Header.Set("X-Codefly-Public-Origin", "https://evil.example")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get("X-Codefly-Gateway-Token"))
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Internal-Token"))
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))

	apiFake.lastHeaders = nil
	req = httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	authenticateFrontendOrigin(req, "https://app.example")
	w = httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "https://app.example", apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Internal-Token"))
}

func TestExtAuthz_AcceptsInternalTokenDuringRotationOverlap(t *testing.T) {
	s := &ExtAuthz{internalToken: "new-token", previousInternalToken: "previous-token"}
	require.True(t, s.acceptsInternalToken("new-token"), "current token accepted")
	require.True(t, s.acceptsInternalToken("previous-token"), "previous token accepted during overlap")
	require.False(t, s.acceptsInternalToken("retired-token"))
	require.False(t, s.acceptsInternalToken(""), "empty candidate never matches")

	// With no previous token configured (steady state) only the current matches.
	s.previousInternalToken = ""
	require.True(t, s.acceptsInternalToken("new-token"))
	require.False(t, s.acceptsInternalToken("previous-token"))

	// An unconfigured credential must never admit a caller.
	require.False(t, (&ExtAuthz{}).acceptsInternalToken(""))
	require.False(t, (&ExtAuthz{}).acceptsInternalToken("anything"))
}

func TestGateway_TrustsPublicOriginFromPreviousInternalTokenDuringRotation(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)
	gw.authz.previousInternalToken = "previous-internal-token"

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	req.Header.Set("X-Codefly-Internal-Token", "previous-internal-token")
	req.Header.Set("X-Codefly-Public-Origin", "https://app.example")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "https://app.example", apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Internal-Token"))
}

func TestGateway_RejectsMalformedOriginFromAuthenticatedFrontend(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	authenticateFrontendOrigin(req, "https://app.example/auth/callback")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))
}

func TestCanonicalPublicOriginAcceptsCodeflyEndpointAddress(t *testing.T) {
	origin, err := canonicalPublicOrigin("http://localhost:54321")
	require.NoError(t, err)
	require.Equal(t, "http://localhost:54321", origin)

	for _, candidate := range []string{
		"localhost:54321",
		"http://localhost:54321/auth/callback",
		"http://localhost:54321?spoof=true",
		"ftp://localhost:54321",
	} {
		_, err := canonicalPublicOrigin(candidate)
		require.Error(t, err, candidate)
	}
}

// ============================================================================
// Unlisted paths — MUST return 404
// ============================================================================

func TestGateway_UnlistedPath_Returns404(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	cases := []struct {
		method string
		path   string
	}{
		{"GET", "/v1/secret-admin-panel"},
		{"POST", "/v1/internal/debug"},
		{"GET", "/api/v1/something"},
		{"DELETE", "/v1/auth/authenticate"}, // wrong method
		{"GET", "/v1/billing/webhook"},      // POST only
		{"GET", "/v1/email/webhook/resend"}, // POST only
		{"GET", "/v1/datasource/github/app/webhook"},
		{"GET", "/v1/datasource/github/webhook/source-1"},
		{"POST", "/v1/status"},                        // GET only
		{"POST", "/v1/datasource/github/webhook"},     // no source id
		{"POST", "/v1/datasource/github/webhook/a/b"}, // one segment only
		{"POST", "/v1/datasource/github/app/webhook/extra"},
		{"GET", "/random"},
		{"GET", "/v2/users"},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			apiFake.lastHeaders = nil
			req := httptest.NewRequest(tc.method, tc.path, nil)
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, http.StatusNotFound, w.Code,
				"unlisted path %s %s must return 404", tc.method, tc.path)
			require.Contains(t, w.Body.String(), "endpoint not exposed")
			require.Nil(t, apiFake.lastHeaders,
				"unlisted path must never reach upstream")
		})
	}
}

// ============================================================================
// Path parameter matching
// ============================================================================

func TestGateway_PathParameterMatching(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)

	token := signValidToken(t, priv)

	cases := []struct {
		method string
		path   string
	}{
		{"GET", "/v1/users/abc-123-def"},
		{"GET", "/v1/users/" + uuid.Must(uuid.NewV7()).String()},
		{"DELETE", "/v1/users/some-uuid"},
		{"POST", "/v1/users/user-123/identities"},
		{"GET", "/v1/users/user-456/identities"},
		{"DELETE", "/v1/mfa/devices/device-789"},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			apiFake.lastHeaders = nil
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Header.Set("authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, 200, w.Code,
				"path with parameter %s %s must match", tc.method, tc.path)
			require.Equal(t, tc.path, apiFake.lastPath)
		})
	}
}

// ============================================================================
// Connect RPC path matching
// ============================================================================
// NOTE: Connect RPC routing is now handled by Envoy only (via EnvoyRouteEntry).
// The Go gateway's RouteMatcher uses RouteEntry which has no Connect field.
// Connect paths that don't match a REST route correctly return 404.

func TestGateway_ConnectRPC_UnlistedMethod_404(t *testing.T) {
	gw, _, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/saas.accounts.v1.UserService/SecretMethod", nil)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusNotFound, w.Code)
	require.Contains(t, w.Body.String(), "endpoint not exposed")
}

// ============================================================================
// Frontend is the module entry and is never proxied by the API gateway.
// ============================================================================

func TestGateway_DoesNotProxyFrontendRoutes(t *testing.T) {
	gw, _, frontendFake, _ := newGatewayHarness(t)

	for _, path := range []string{
		"/",
		"/auth/login",
		"/admin/installed-plugin/page",
		"/_next/static/chunks/app.js",
		"/api/fixtures",
	} {
		t.Run(path, func(t *testing.T) {
			frontendFake.lastPath = ""
			req := httptest.NewRequest(http.MethodGet, path, nil)
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, http.StatusNotFound, w.Code)
			require.Empty(t, frontendFake.lastPath)
		})
	}
}

func TestGateway_UnknownFrontendLikePathsRemainClosed(t *testing.T) {
	gw, _, frontendFake, _ := newGatewayHarness(t)
	for _, path := range []string{"/unknown", "/api/unknown", "/v1/unknown"} {
		frontendFake.lastPath = ""
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)

		require.Equal(t, http.StatusNotFound, w.Code)
		require.Empty(t, frontendFake.lastPath)
	}
}

// ============================================================================
// Health checks — self service
// ============================================================================

func TestGateway_HealthCheck_Self(t *testing.T) {
	gw, _, _, _ := newGatewayHarness(t)

	for _, path := range []string{"/health", "/healthz", "/ready"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)

			require.Equal(t, 200, w.Code)
			require.Contains(t, w.Body.String(), `"status":"ok"`)
		})
	}
}

func TestGateway_LivenessDoesNotDependOnExtAuthzOrUpstreams(t *testing.T) {
	matcher := NewRouteMatcher([]*RouteEntry{{Service: "accounts", Method: "GET", Path: "/v1/users", Protected: true}, {Service: "self", Method: "GET", Path: "/health"}}, nil)
	gateway := NewGateway(nil, matcher, nil, nil, newFakeSolutionRegistry(), newFakeClientRegistry())
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestGateway_ReadinessRequiresEveryRoutedUpstream(t *testing.T) {
	available := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(available.Close)
	availableURL, err := url.Parse(available.URL)
	require.NoError(t, err)

	matcher := NewRouteMatcher([]*RouteEntry{
		{Service: "accounts", Method: "GET", Path: "/v1/users", Protected: true},
		{Service: "self", Method: "GET", Path: "/ready", Protected: false},
	}, nil)

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	unavailableURL, err := url.Parse(unavailable.URL)
	require.NoError(t, err)
	unavailable.Close()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ready := &ExtAuthz{keys: staticAccessKeys(pub)}

	gateway := NewGateway(ready, matcher, map[string]*url.URL{"accounts": unavailableURL}, nil, newFakeSolutionRegistry(), newFakeClientRegistry())
	req := httptest.NewRequest(http.MethodGet, "/ready", nil)
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), "accounts")

	gateway = NewGateway(ready, matcher, map[string]*url.URL{"accounts": availableURL}, nil, newFakeSolutionRegistry(), newFakeClientRegistry())
	w = httptest.NewRecorder()
	gateway.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
}

// ============================================================================
// Identity header stripping — caller cannot spoof auth headers
// ============================================================================

func TestGateway_StripsCallerInjectedIdentityHeaders(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	// Public path — no ext_authz check will set identity headers. If the caller
	// injected them, the gateway MUST strip them so the upstream never
	// sees forged identity.
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	req.Header.Set("x-user-id", "attacker-spoofed-uuid")
	req.Header.Set("x-org-role", "owner")
	req.Header.Set("x-platform-role", "super_admin")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, 200, w.Code)
	require.Equal(t, "", apiFake.lastHeaders.Get("x-user-id"),
		"caller-injected x-user-id must be stripped on public routes")
	require.Equal(t, "", apiFake.lastHeaders.Get("x-org-role"),
		"caller-injected x-org-role must be stripped")
	require.Equal(t, "", apiFake.lastHeaders.Get("x-platform-role"),
		"caller-injected x-platform-role must be stripped")
}

func TestGateway_PublicAccountsRouteReceivesBackendCapabilities(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/authenticate", strings.NewReader(`{}`))
	req.Header.Set("X-Codefly-Gateway-Token", "caller-controlled")
	req.Header.Set("X-Codefly-Public-Origin", "https://evil.example")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "test-gateway-token", apiFake.lastHeaders.Get("X-Codefly-Gateway-Token"))
	require.Empty(t, apiFake.lastHeaders.Get("X-Codefly-Public-Origin"))
}

func TestGateway_AuthenticatedRequest_CallerHeadersOverridden(t *testing.T) {
	gw, apiFake, _, priv := newGatewayHarness(t)

	token := signValidToken(t, priv)
	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("authorization", "Bearer "+token)
	// Attacker attempts to set platform_role via request header
	req.Header.Set("x-platform-role", "attacker-claim")
	req.Header.Set("x-user-id", "attacker-sub")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, 200, w.Code)
	// Must be the ext_authz-derived values from the JWT, not the forged ones
	require.Equal(t, "super_admin", apiFake.lastHeaders.Get("x-platform-role"))
	require.NotEqual(t, "attacker-sub", apiFake.lastHeaders.Get("x-user-id"))
}

// ============================================================================
// Deny behavior
// ============================================================================

func TestGateway_InvalidToken_Denied_NoUpstreamCall(t *testing.T) {
	gw, apiFake, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("authorization", "Bearer total-garbage")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Nil(t, apiFake.lastHeaders, "invalid token must not reach upstream")
}

func TestGateway_NoRoute_404(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	authz := &ExtAuthz{
		keys:     staticAccessKeys(pub),
		issuer:   "saas-starter",
		audience: "saas-starter",
		revoker:  noopRevoker{},
	}

	// Empty route config — nothing is whitelisted.
	matcher := NewRouteMatcher([]*RouteEntry{}, nil)
	gateway := NewGateway(authz, matcher, map[string]*url.URL{}, nil, newFakeSolutionRegistry(), newFakeClientRegistry())

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)

	require.Equal(t, http.StatusNotFound, w.Code)
}

// ============================================================================
// Security headers on error responses
// ============================================================================

func TestGateway_ErrorResponse_HasNosniff(t *testing.T) {
	gw, _, _, _ := newGatewayHarness(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
}

// ============================================================================
// Exact method matching — same path, different methods
// ============================================================================

func TestGateway_ExactMethodMatching(t *testing.T) {
	gw, _, _, priv := newGatewayHarness(t)

	token := signValidToken(t, priv)

	// GET /v1/users is listed (required auth)
	req := httptest.NewRequest(http.MethodGet, "/v1/users", nil)
	req.Header.Set("authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, 200, w.Code)

	// PUT /v1/users is NOT listed — should 404
	req = httptest.NewRequest(http.MethodPut, "/v1/users", nil)
	req.Header.Set("authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestGateway_ConnectProtocol_AuthenticatedEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	authz := &ExtAuthz{
		keys:         staticAccessKeys(pub),
		issuer:       "saas-starter",
		audience:     "saas-starter",
		gatewayToken: "test-gateway-token",
		revoker:      noopRevoker{},
	}

	upstream := &fakeUpstream{body: `{"user":{"id":"user-1"}}`}
	upstreamServer := httptest.NewServer(upstream)
	t.Cleanup(upstreamServer.Close)
	upstreamURL, err := url.Parse(upstreamServer.URL)
	require.NoError(t, err)

	procedure := "/saas.accounts.v1.UserService/GetSelf"
	matcher := NewRouteMatcher(nil, []*RouteEntry{{
		Service: "accounts_connect", Method: http.MethodPost, Path: procedure, Protected: true,
	}})
	gateway := NewGateway(authz, matcher, map[string]*url.URL{"accounts_connect": upstreamURL}, nil, newFakeSolutionRegistry(), newFakeClientRegistry())

	req := httptest.NewRequest(http.MethodPost, procedure, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, procedure, upstream.lastPath)
	require.Equal(t, http.MethodPost, upstream.lastMethod)
	require.NotEmpty(t, upstream.lastHeaders.Get("X-User-Id"))
	require.Equal(t, "test-gateway-token", upstream.lastHeaders.Get("X-Codefly-Gateway-Token"))
	require.Equal(t, "1", upstream.lastHeaders.Get("Connect-Protocol-Version"))
}

func TestGateway_LegacyConnectProcedureRewritesToV1(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	authz := &ExtAuthz{
		keys:         staticAccessKeys(pub),
		issuer:       "saas-starter",
		audience:     "saas-starter",
		gatewayToken: "test-gateway-token",
		revoker:      noopRevoker{},
	}

	upstream := &fakeUpstream{body: `{}`}
	upstreamServer := httptest.NewServer(upstream)
	t.Cleanup(upstreamServer.Close)
	upstreamURL, err := url.Parse(upstreamServer.URL)
	require.NoError(t, err)

	legacy := "/customers.UserService/GetSelf"
	canonical := "/saas.accounts.v1.UserService/GetSelf"
	matcher := NewRouteMatcher(nil, []*RouteEntry{{
		Service:      "accounts_connect",
		Method:       http.MethodPost,
		Path:         legacy,
		UpstreamPath: canonical,
		Protected:    true,
	}})
	gateway := NewGateway(authz, matcher, map[string]*url.URL{"accounts_connect": upstreamURL}, nil, newFakeSolutionRegistry(), newFakeClientRegistry())

	req := httptest.NewRequest(http.MethodPost, legacy, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+signValidToken(t, priv))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, canonical, upstream.lastPath)
}
