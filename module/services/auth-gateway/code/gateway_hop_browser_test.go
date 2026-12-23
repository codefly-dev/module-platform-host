package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/emptypb"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// A browser's module call through the hop: the gateway authenticates the
// person, the authority issues the person's Work Context at the module the
// published routes name for the path, and the hop's face receives the call
// with that context and nothing else about who the caller is. The face is a
// recorder here; gateway_hop_test.go runs the hop library's own face.

const listCollection = "/documents.v1.DocumentsService/ListCollection"

// testHopRoutes is a composition of two modules: documents serving Connect,
// tracing serving HTTP.
func testHopRoutes(t *testing.T) *routing.Routing {
	t.Helper()
	routes := &routing.Routing{Schema: routing.RoutingSchema, Endpoints: []routing.RouteEndpoint{
		{Audience: "documents", Service: "documents", Endpoint: "connect", Transport: "connect",
			Address: "http://127.0.0.1:1", Package: "documents", Version: "0.1.0", Digest: "sha256:d",
			Methods: []string{listCollection}},
		{Audience: "tracing", Service: "query", Endpoint: "http", Transport: "http",
			Address: "http://127.0.0.1:2", Package: "tracing", Version: "0.1.0", Digest: "sha256:t",
			Methods: []string{"GET /v1/traces/{id}"}},
	}}
	require.NoError(t, routes.Validate())
	return routes
}

// issuerFake is the authority's Issue: it records who asked for which module
// and answers a token named after both, or the refusal it is given.
type issuerFake struct {
	mu      sync.Mutex
	calls   int
	bearer  string
	request *authorityv1.IssueRequest
	refuse  error
}

func (f *issuerFake) Issue(ctx context.Context, in *authorityv1.IssueRequest, _ ...grpc.CallOption) (*authorityv1.IssueResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	md, _ := metadata.FromOutgoingContext(ctx)
	f.bearer = strings.Join(md.Get("authorization"), ",")
	f.request = in
	if f.refuse != nil {
		return nil, f.refuse
	}
	return &authorityv1.IssueResponse{Token: "wc-for-" + in.GetAudience(), ExpiresAtUnix: time.Now().Add(5 * time.Minute).Unix()}, nil
}

// faceRecorder stands in for the hop's HTTP face.
type faceRecorder struct {
	calls  int
	header http.Header
	path   string
}

func (f *faceRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls++
	f.header = r.Header.Clone()
	f.path = r.URL.Path
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("module-answer"))
}

func hopBrowserHarness(t *testing.T) (*Gateway, *issuerFake, *faceRecorder, string) {
	t.Helper()
	gw, _, _, priv := newGatewayHarness(t)
	issuer, face := &issuerFake{}, &faceRecorder{}
	gw.hop = &hopRole{modules: []string{"documents", "tracing"}, routes: testHopRoutes(t), issuer: issuer, face: face,
		credential: func() (string, error) { return "gateway-workload", nil }}
	return gw, issuer, face, signValidToken(t, priv)
}

func TestHopBrowserCallReachesTheHopWithOnlyThePersonsWorkContext(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)

	req := httptest.NewRequest(http.MethodPost, listCollection, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Cookie", "codefly_rt=a-refresh-token")
	req.Header.Set("X-User-Id", "someone-else")
	req.Header.Set(hop.WorkContextKey, "a-context-the-caller-chose")
	req.Header.Set("X-Codefly-Hop-Proof", "a-forged-admission")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "module-answer", w.Body.String())
	require.Equal(t, 1, face.calls)
	require.Equal(t, listCollection, face.path)
	require.Equal(t, []string{"wc-for-documents"}, face.header.Values(hop.WorkContextKey),
		"the hop is handed the Work Context the authority issued, and only that one")
	for _, name := range []string{"Authorization", "Cookie", "X-User-Id", "X-Org-Id", "X-Credential-Kind", "X-Codefly-Hop-Proof", "X-Codefly-Gateway-Token"} {
		require.Empty(t, face.header.Values(name), "%s reached the hop", name)
	}

	require.Equal(t, "documents", issuer.request.GetAudience())
	require.NotNil(t, issuer.request.GetPerson(), "the Work Context is the person's")
	require.Equal(t, "Bearer "+bearer, issuer.bearer, "the authority authenticates the person by their own session")
}

func TestHopBrowserCallToAnHTTPRouteNamesItsModule(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/traces/abc", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "tracing", issuer.request.GetAudience())
	require.Equal(t, []string{"wc-for-tracing"}, face.header.Values(hop.WorkContextKey))
}

func TestHopBrowserChecksCurrentAuthorityOnEachCall(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)
	call := func() int {
		req := httptest.NewRequest(http.MethodPost, listCollection, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		return w.Code
	}
	require.Equal(t, http.StatusOK, call())
	issuer.refuse = status.Error(codes.PermissionDenied, "installation grant ended")
	require.Equal(t, http.StatusForbidden, call())
	require.Equal(t, 1, face.calls)
	issuer.refuse = nil
	require.Equal(t, http.StatusOK, call())
	require.Equal(t, 2, face.calls)
}

func TestHopBrowserCallWithoutASessionIsRefusedBeforeTheAuthority(t *testing.T) {
	gw, issuer, face, _ := hopBrowserHarness(t)
	req := httptest.NewRequest(http.MethodPost, listCollection, strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	require.Zero(t, issuer.calls)
	require.Zero(t, face.calls)
}

func TestHopBrowserCallTheAuthorityRefusesNamesItsReason(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)
	issuer.refuse = status.Error(codes.PermissionDenied, "no installation of documents grants this person")
	req := httptest.NewRequest(http.MethodPost, listCollection, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)

	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "the authority refused this person at documents: no installation of documents grants this person")
	require.Zero(t, face.calls)
}

// A path no module publishes is answered as any unexposed path, and a module
// path on a gateway that stands no hop (a local run) is too: nothing reaches a
// module except through the hop.
func TestHopNoRouteReachesAModuleDirectly(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/nothing-publishes-this", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Zero(t, issuer.calls)
	require.Zero(t, face.calls)

	// A declared module record names an upstream in the registry; it is not a
	// route.
	module := declareModule(t, gw, "documents")
	gw.hop = nil
	for _, path := range []string{listCollection, "/v1/documents/collection"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotFound, w.Code, path)
	}
	require.Zero(t, module.calls, "the module was reached without the hop")
}

// The same procedure published by two modules is refused rather than sent to
// either.
func TestHopBrowserCallAnAmbiguousRouteIsRefused(t *testing.T) {
	gw, issuer, face, bearer := hopBrowserHarness(t)
	routes := testHopRoutes(t)
	second := routes.Endpoints[0]
	second.Audience, second.Package = "records", "records"
	routes.Endpoints = append(routes.Endpoints, second)
	gw.hop.routes, gw.hop.modules = routes, []string{"documents", "records", "tracing"}

	req := httptest.NewRequest(http.MethodPost, listCollection, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "published by more than one module (documents, records)")
	require.Zero(t, issuer.calls)
	require.Zero(t, face.calls)
}

func TestHopModulesReadsTheComposition(t *testing.T) {
	require.Equal(t, []string{"documents", "tracing"}, hopModules(" tracing,documents,, tracing "))
	require.Empty(t, hopModules(""))
}

func TestHopBrowserConnectClientKeepsAuthorityRefusal(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unavailable, codes.Unauthenticated} {
		t.Run(code.String(), func(t *testing.T) {
			gw, issuer, face, bearer := hopBrowserHarness(t)
			const reason = "the current installation does not grant this person"
			issuer.refuse = status.Error(code, reason)
			server := httptest.NewServer(gw)
			defer server.Close()
			client := connect.NewClient[emptypb.Empty, emptypb.Empty](server.Client(), server.URL+listCollection)
			request := connect.NewRequest(&emptypb.Empty{})
			request.Header().Set("Authorization", "Bearer "+bearer)
			_, err := client.CallUnary(context.Background(), request)
			require.Equal(t, connect.Code(code), connect.CodeOf(err))
			if code == codes.Unavailable {
				// A failure names the module and the code; the authority's
				// message stays in the gateway's log.
				require.ErrorContains(t, err, "the authority gave no answer for this person at documents (Unavailable)")
				require.NotContains(t, err.Error(), reason)
			} else {
				require.ErrorContains(t, err, reason)
			}
			require.Zero(t, face.calls)
		})
	}
}

// The browser alias is terminal: neither an unpublished path nor a hostile
// suffix may fall through to the gateway's internally trusted handlers.
func TestBrowserAliasOnlyServesPublishedPersonCalls(t *testing.T) {
	for _, path := range []string{
		"/_browser" + listCollection,
		"/_browser/solutions/_registry",
		"/_browser/modules/_work-context",
		"/_browser/host.authority.v1.AuthorityService/Issue",
		"/_browser/saas.accounts.v1.ModuleCapabilitiesService/MintModuleWorkContext",
		"/_browser/example.v1.Missing/Read",
		"/_browser/../solutions/_registry",
		"/_browser/documents.v1.DocumentsService%2fListCollection",
		"/_browser/documents.v1.DocumentsService/%4cistCollection",
		"/_browser/documents.v1.DocumentsService/ListCollection/extra",
		"/_browser/https://example.com/Read",
	} {
		t.Run(path, func(t *testing.T) {
			gw, issuer, face, bearer := hopBrowserHarness(t)
			req := listCollectionRequest(path)
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("X-Codefly-Internal-Token", "caller-supplied")
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)
			if path == "/_browser"+listCollection {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				require.Equal(t, listCollection, face.path)
				require.Equal(t, 1, issuer.calls)
				require.Empty(t, face.header.Get("X-Codefly-Internal-Token"))
			} else {
				require.GreaterOrEqual(t, w.Code, 400, w.Body.String())
				require.Zero(t, issuer.calls)
				require.Zero(t, face.calls)
			}
		})
	}
}

func TestBrowserAliasRetainsSessionAndMethodRefusals(t *testing.T) {
	for _, tc := range []struct{ method, bearer string }{{"GET", "valid"}, {"POST", ""}, {"POST", "invalid"}} {
		t.Run(tc.method+"/"+tc.bearer, func(t *testing.T) {
			gw, issuer, face, bearer := hopBrowserHarness(t)
			req := httptest.NewRequest(tc.method, "/_browser"+listCollection, nil)
			if tc.bearer == "valid" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			if tc.bearer == "invalid" {
				req.Header.Set("Authorization", "Bearer invalid")
			}
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)
			require.GreaterOrEqual(t, w.Code, 400)
			require.Zero(t, issuer.calls)
			require.Zero(t, face.calls)
		})
	}
}

func TestBrowserAliasUsesTheExistingSignedHop(t *testing.T) {
	gw, _, module, _, bearer := hopHarness(t)
	req := listCollectionRequest("/_browser" + listCollection)
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, 1, module.reached)
	require.NotEmpty(t, module.arrived.Get("X-Codefly-Hop-Proof"))
	require.Empty(t, module.arrived.Get("Authorization"))
}

func TestBrowserAliasRefusesBeforeInternalOrCatalogDispatch(t *testing.T) {
	for _, mode := range []string{"no hop", "catalog collision", "ambiguous publication"} {
		t.Run(mode, func(t *testing.T) {
			gw, issuer, face, bearer := hopBrowserHarness(t)
			switch mode {
			case "no hop":
				gw.hop = nil
			case "catalog collision":
				gw.matcher.connectRoutes[listCollection] = &RouteEntry{Service: "accounts", Method: http.MethodPost, Path: listCollection}
			case "ambiguous publication":
				routes := testHopRoutes(t)
				second := routes.Endpoints[0]
				second.Audience, second.Package = "records", "records"
				routes.Endpoints = append(routes.Endpoints, second)
				gw.hop.routes, gw.hop.modules = routes, []string{"documents", "records", "tracing"}
			}
			req := listCollectionRequest("/_browser" + listCollection)
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("X-Codefly-Internal-Token", "test-internal-token")
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, req)
			want := http.StatusNotFound
			if mode == "ambiguous publication" {
				want = http.StatusConflict
			}
			require.Equal(t, want, w.Code, w.Body.String())
			require.Zero(t, issuer.calls)
			require.Zero(t, face.calls)
		})
	}
	gw, issuer, face, bearer := hopBrowserHarness(t)
	for _, path := range []string{"/solutions/_registry", "/modules/_work-context", "/solutions/_work-context"} {
		req := httptest.NewRequest(http.MethodGet, "/_browser"+path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("X-Codefly-Internal-Token", "test-internal-token")
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	}
	require.Zero(t, issuer.calls)
	require.Zero(t, face.calls)
}

func TestBrowserAliasConnectClientKeepsAuthorityRefusal(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unavailable, codes.Unauthenticated} {
		t.Run(code.String(), func(t *testing.T) {
			gw, issuer, face, bearer := hopBrowserHarness(t)
			const reason = "the current installation does not grant this person"
			issuer.refuse = status.Error(code, reason)
			server := httptest.NewServer(gw)
			defer server.Close()
			client := connect.NewClient[emptypb.Empty, emptypb.Empty](server.Client(), server.URL+"/_browser"+listCollection)
			request := connect.NewRequest(&emptypb.Empty{})
			request.Header().Set("Authorization", "Bearer "+bearer)
			_, err := client.CallUnary(context.Background(), request)
			require.Equal(t, connect.Code(code), connect.CodeOf(err))
			if code == codes.Unavailable {
				// A failure names the module and the code; the authority's
				// message stays in the gateway's log.
				require.ErrorContains(t, err, "the authority gave no answer for this person at documents (Unavailable)")
				require.NotContains(t, err.Error(), reason)
			} else {
				require.ErrorContains(t, err, reason)
			}
			require.Zero(t, face.calls)
		})
	}
}

// A module call the frontend proxies for a page names the page beside its
// internal token, and the authority is asked to issue through that page's
// target's binding (page_target). A missing token or an invalid page alias
// must stop a named call before issuance. The page never reaches the module,
// and two pages hold two contexts.
func TestBrowserAliasNamesThePageItServesToTheAuthority(t *testing.T) {
	call := func(gw *Gateway, bearer, token, page string, want int) {
		t.Helper()
		req := listCollectionRequest("/_browser" + listCollection)
		req.Header.Set("Authorization", "Bearer "+bearer)
		if token != "" {
			req.Header.Set("X-Codefly-Internal-Token", token)
		}
		req.Header.Set(browserPageHeader, page)
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		require.Equal(t, want, w.Code, w.Body.String())
	}
	gw, issuer, face, bearer := hopBrowserHarness(t)
	call(gw, bearer, "test-internal-token", "org-directory", http.StatusOK)
	require.Equal(t, "org-directory", issuer.request.GetPageTarget())
	require.Equal(t, "gateway-workload", issuer.request.GetActor().GetCredential(), "the edge proves it names the page")
	require.Equal(t, "documents", issuer.request.GetAudience())
	require.Empty(t, face.header.Get(browserPageHeader), "the page is the authority's question, never the module's")
	call(gw, bearer, "test-internal-token", "notes", http.StatusOK)
	require.Equal(t, 2, issuer.calls, "another page is another context")
	require.Equal(t, "notes", issuer.request.GetPageTarget())

	for _, tc := range []struct{ token, page string }{{"caller-supplied", "org-directory"}, {"", "org-directory"}, {"test-internal-token", "Org/Directory"}} {
		gw, issuer, face, bearer := hopBrowserHarness(t)
		call(gw, bearer, tc.token, tc.page, http.StatusForbidden)
		require.Zero(t, issuer.calls, "untrusted page cannot fall back to personal access")
		require.Zero(t, face.calls)
	}
}
