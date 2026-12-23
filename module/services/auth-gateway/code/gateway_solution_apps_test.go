package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

const (
	appActivateJSON = `{"kind":"activate","installationId":"inst","revision":0,"digest":"reviewed","installationRevision":2}`
	appInspectJSON  = `{"kind":"inspect","installationId":"inst"}`
	appOpenJSON     = `{"kind":"open","installationId":"inst","app":"viewer"}`
	appRunJSON      = `{"kind":"run","installationId":"inst","app":"viewer","operation":"items.list","ticket":"ticket-one","revision":1,"digest":"reviewed"}`
	appViewJSON     = `{"installationRevision":2,"installationId":"inst","target":"desk","protected":true,"manager":true,"revision":1,"digest":"reviewed","apps":[{"name":"viewer","title":"Viewer","user":true,"admin":false,"suspended":false,"actions":[{"label":"Items","operation":"items.list"}]}],"grants":[{"app":"viewer","team":"members","role":"user"}]}`
)

func appRequest(bearer, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, solutionAppsPath, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Codefly-Internal-Token", "test-internal-token")
	return r
}

func appAccounts(t *testing.T, g *Gateway, body string) *fakeUpstream {
	t.Helper()
	accounts := &fakeUpstream{body: body, responseHeaders: http.Header{
		"Content-Type": {"application/json"}, "Set-Cookie": {"private"}, "Location": {"/private"},
	}}
	srv := httptest.NewServer(accounts)
	t.Cleanup(srv.Close)
	g.upstreams["accounts"] = MustURL(srv.URL)
	g.solutionApps = true
	return accounts
}

func appReply(t *testing.T, g *Gateway, r *http.Request, status int) string {
	t.Helper()
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	require.Equal(t, status, w.Code)
	require.Equal(t, "application/json", w.Header().Get("Content-Type"))
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	for _, header := range []string{"Location", "Set-Cookie", "Access-Control-Allow-Origin", "Authorization", appActorHeader, hop.WorkContextKey} {
		require.Empty(t, w.Header().Get(header))
	}
	if status != http.StatusOK {
		require.JSONEq(t, `{"error":"`+http.StatusText(status)+`"}`, w.Body.String())
	}
	return w.Body.String()
}

func TestSolutionAppsOnlyOptInOnLocalRuns(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("CODEFLY__ENVIRONMENT", "local")
	for _, flag := range []string{"", "0", "true", "1 ", "1"} {
		t.Setenv("CODEFLY_HOST_SOLUTION_APPS", flag)
		enabled, err := configuredSolutionApps()
		require.NoError(t, err)
		require.Equal(t, flag == "1", enabled)
	}
	t.Setenv("CODEFLY__ENVIRONMENT", "production")
	enabled, err := configuredSolutionApps()
	require.Error(t, err)
	require.False(t, enabled)
	t.Setenv("CODEFLY__ENVIRONMENT", "local")
	t.Setenv("KUBERNETES_SERVICE_HOST", "present")
	enabled, err = configuredSolutionApps()
	require.Error(t, err)
	require.False(t, enabled)
}

func TestSolutionAppsPublicContract(t *testing.T) {
	g, accounts, module, bearer, _ := appRunHarness(t)
	actor, err := workloadCredential()
	require.NoError(t, err)
	candidate := `{"installationRevision":2,"installationId":"inst","target":"desk","protected":false,"manager":true,"revision":0,"digest":"","availableDigest":"reviewed","apps":[{"name":"viewer","title":"Viewer","user":false,"admin":false,"suspended":false,"actions":[]}],"grants":[]}`
	for _, tc := range []struct{ request, answer string }{
		{appInspectJSON, candidate},
		{appActivateJSON, appViewJSON},
		{`{"kind":"grant","installationId":"inst","revision":1,"digest":"reviewed","app":"viewer","team":"members","role":"user"}`, appViewJSON},
		{`{"kind":"revoke","installationId":"inst","revision":1,"digest":"reviewed","app":"viewer","team":"members","role":"admin"}`, appViewJSON},
		{`{"kind":"suspend","installationId":"inst","revision":1,"digest":"reviewed","app":"viewer"}`, appViewJSON},
		{`{"kind":"resume","installationId":"inst","revision":1,"digest":"reviewed","app":"viewer"}`, appViewJSON},
		{appOpenJSON, strings.Replace(appViewJSON, `"label":"Items"`, `"label":"Items","ticket":"ticket-one"`, 1)},
	} {
		accounts.body = tc.answer
		req := appRequest(bearer, tc.request)
		for _, key := range []string{"Cookie", "X-Org-Id", appActorHeader, browserPageHeader, "X-Codefly-App", "X-Codefly-Hop-Proof", "Grpc-Metadata-Authorization", "X-Other"} {
			req.Header.Set(key, "untrusted")
		}
		require.JSONEq(t, tc.answer, appReply(t, g, req, 200))
		require.Equal(t, http.MethodPost, accounts.lastMethod)
		require.Equal(t, "/internal/solution-apps", accounts.lastPath)
		require.JSONEq(t, tc.request, accounts.lastBody)
		require.Equal(t, "Bearer "+bearer, accounts.lastHeaders.Get("Authorization"))
		require.Equal(t, actor, accounts.lastHeaders.Get(appActorHeader))
		require.Equal(t, "application/json", accounts.lastHeaders.Get("Content-Type"))
		for _, key := range []string{"Cookie", "X-Codefly-Internal-Token", "X-Codefly-Gateway-Token", "X-Org-Id", browserPageHeader, "X-Codefly-App", "X-Codefly-Hop-Proof", "Grpc-Metadata-Authorization", "X-Other"} {
			require.Empty(t, accounts.lastHeaders.Values(key), key)
		}
	}
	require.Zero(t, module.reached)
	g.hop.front.Close()
	before := accounts.calls
	appReply(t, g, appRequest(bearer, appRunJSON), 503)
	appReply(t, g, appRequest(bearer, appActivateJSON), 503)
	require.Equal(t, before, accounts.calls)
}

func TestSolutionAppsRejectBeforeAccounts(t *testing.T) {
	g, issuer, face, bearer := hopBrowserHarness(t)
	accounts := appAccounts(t, g, appViewJSON)
	g.solutionApps = false
	appReply(t, g, appRequest(bearer, appActivateJSON), 404)
	g.solutionApps = true
	for _, tc := range []struct {
		status int
		change func(*http.Request)
	}{
		{404, func(r *http.Request) { r.Method = http.MethodGet }},
		{404, func(r *http.Request) { r.URL.RawPath = "/%5Fsolution-apps" }},
		{404, func(r *http.Request) { r.URL.Path += "/other" }},
		{400, func(r *http.Request) { r.URL.RawQuery = "app=other" }},
		{400, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }},
		{400, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }},
		{400, func(r *http.Request) { r.Header.Set(hop.WorkContextKey, "old") }},
		{401, func(r *http.Request) { r.Header.Del("X-Codefly-Internal-Token") }},
		{401, func(r *http.Request) { r.Header.Add("X-Codefly-Internal-Token", "another") }},
		{401, func(r *http.Request) { r.Header.Del("Authorization") }},
		{401, func(r *http.Request) { r.Header.Add("Authorization", "Bearer second") }},
		{401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer cfly_sk_example") }},
		{401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer forged") }},
	} {
		req := appRequest(bearer, appRunJSON)
		tc.change(req)
		appReply(t, g, req, tc.status)
	}
	for _, body := range []string{
		`null`, `[]`, appInspectJSON + `{}`, strings.Repeat(" ", appRequestLimit) + appInspectJSON,
		`{"kind":"check-legacy","target":"desk"}`, `{"kind":"inspect","installationId":1}`,
		`{"kind":"inspect","installationId":"inst","app":null}`, `{"kind":"inspect","installationId":"inst","app":""}`,
		`{"kind":"activate","installationId":"inst","digest":"reviewed","installationRevision":2}`,
		`{"kind":"activate","installationId":"inst","revision":0,"digest":"reviewed"}`,
		`{"kind":"inspect","installationId":"inst","installationRevision":2}`,
		strings.Replace(appRunJSON, `"revision":1`, `"revision":1,"installationRevision":2`, 1),
		`{"kind":"revoke","installationId":"inst","app":"viewer","team":"members","role":"user"}`,
		`{"kind":"grant","installationId":"inst","app":"viewer","team":"members","role":"manager","revision":1,"digest":"reviewed"}`,
		strings.Replace(appRunJSON, `"kind"`, `"Kind"`, 1),
		strings.Replace(appRunJSON, `"app"`, `"app":"other","\u0061pp"`, 1),
		strings.Replace(appRunJSON, `"app"`, `"input":{},"app"`, 1),
		strings.Replace(appRunJSON, `"app"`, `"team":"members","app"`, 1),
		strings.Replace(appRunJSON, `,"digest":"reviewed"`, "", 1),
		strings.Replace(appRunJSON, `,"ticket":"ticket-one"`, "", 1),
		strings.Replace(appRunJSON, `,"revision":1`, "", 1),
	} {
		appReply(t, g, appRequest(bearer, body), 400)
	}
	for _, rev := range []string{"0", "-1", "1.5", "9007199254740992", "null", `"1"`} {
		appReply(t, g, appRequest(bearer, strings.Replace(appActivateJSON, `"installationRevision":2`, `"installationRevision":`+rev, 1)), 400)
		appReply(t, g, appRequest(bearer, strings.Replace(appRunJSON, `"revision":1`, `"revision":`+rev, 1)), 400)
	}
	g.hop.credential = nil
	appReply(t, g, appRequest(bearer, appInspectJSON), 503)
	require.Zero(t, accounts.calls)
	require.Zero(t, issuer.calls)
	require.Zero(t, face.calls)
}

func TestSolutionAppsPrivateResponsesStayPrivate(t *testing.T) {
	g, _, face, bearer := hopBrowserHarness(t)
	accounts := appAccounts(t, g, `{"error":"private detail"}`)
	accounts.statusCode = 404
	accounts.responseHeaders.Set("X-Codefly-App-Access", "ordinary/v1")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, appRequest(bearer, appInspectJSON))
	require.Equal(t, 404, w.Code)
	require.Equal(t, "ordinary/v1", w.Header().Get("X-Codefly-App-Access"))
	accounts.responseHeaders.Del("X-Codefly-App-Access")
	for _, code := range []int{400, 401, 403, 404, 409, 503, 307, 500, 201} {
		accounts.statusCode = code
		want := code
		if code == 307 || code == 500 || code == 201 || code == 404 {
			want = 503
		}
		appReply(t, g, appRequest(bearer, appInspectJSON), want)
	}
	accounts.statusCode = 200
	for _, body := range []string{
		`{"token":"private"}`, `{}`, appViewJSON + appViewJSON,
		strings.Replace(appViewJSON, `"installationRevision":2,`, "", 1),
		strings.Replace(appViewJSON, `"installationRevision":2`, `"installationRevision":0`, 1),
		strings.Replace(appViewJSON, `"installationRevision":2`, `"installationRevision":9007199254740992`, 1),
		strings.Replace(appViewJSON, `"inst"`, `"other"`, 1),
		strings.Replace(appViewJSON, `"manager":true,`, "", 1),
		strings.Replace(appViewJSON, `"title"`, `"availableDigest":"hidden","title"`, 1),
		strings.Replace(appViewJSON, `"label"`, `"call":{},"label"`, 1),
		strings.Replace(appViewJSON, `"label"`, `"ticket":"private","label"`, 1),
		strings.Replace(appViewJSON, "Viewer", "gateway-workload", 1),
		strings.Replace(appViewJSON, "Viewer", "test-internal-token", 1),
		strings.Replace(appViewJSON, "Viewer", bearer, 1),
		strings.Replace(appViewJSON, "Viewer", `https:\u002f\u002fexample.invalid`, 1),
	} {
		accounts.body = body
		appReply(t, g, appRequest(bearer, appInspectJSON), 503)
	}
	accounts.statusCode, accounts.body = 404, "page not found"
	accounts.responseHeaders.Set("Content-Type", "text/plain")
	appReply(t, g, appRequest(bearer, appInspectJSON), 503)
	require.Zero(t, face.calls)
}

// A genuine single-use child lets the gateway verify the seal, parent
// session and binding before the real hop signs and the module admits it.
type appTestKeys struct {
	*hostAuthority
	key ed25519.PublicKey
}

func (k appTestKeys) Keys(ctx context.Context, req *authorityv1.KeysRequest, opts ...grpc.CallOption) (*authorityv1.KeysResponse, error) {
	out, err := k.hostAuthority.Keys(ctx, req, opts...)
	if err != nil {
		return nil, err
	}
	out.Keys = append(out.Keys, &authorityv1.PublicKey{KeyId: "app-test", Algorithm: workcontext.Algorithm, Purpose: "work-context", PublicKey: k.key})
	return out, nil
}

func appRunHarness(t *testing.T) (*Gateway, *fakeUpstream, *verifyingModule, string, solutionAppIssue) {
	t.Helper()
	g, authority, module, _, bearer := hopHarness(t)
	var person accessClaims
	_, _, err := jwt.NewParser().ParseUnverified(bearer, &person)
	require.NoError(t, err)
	pub, priv := mustEd25519(t)
	keys := appTestKeys{authority, pub}
	g.workContext = newWorkContextVerifier(keys)
	module.verifier, err = hop.NewVerifier(t.Context(), keys, "documents", hoptest.Replay())
	require.NoError(t, err)

	seals := workcontext.NewMemorySealSource()
	require.NoError(t, seals.Put(person.Subject, workcontext.Seal{InstallationID: "inst", InstallationRevision: 2}))
	require.NoError(t, seals.PutEpoch(person.Subject, 1))
	require.NoError(t, seals.PutEpoch("desk", 1))
	binding := person.OrgID + "/desk/items"
	require.NoError(t, seals.PutBinding(workcontext.OperationBinding{ID: binding, PrincipalID: "desk", InstallationID: "inst", Revision: 1, Incarnation: 1}))
	a := &workcontext.Authority{Issuer: hoptest.Issuer, KeyID: "app-test", Signer: priv, Seals: seals, Revisions: workcontext.FixedRevision(1)}
	scopes := []*basev1.WorkScopeV1{{ResourceKind: "items", Actions: []string{"read"}}}
	root, _, err := a.Start(t.Context(), workcontext.StartInput{
		TenantID: person.OrgID, OrganizationID: person.OrgID, OwnerPrincipalID: person.Subject, OwnerPrincipalKind: "human",
		TaskID: "solution-app:v1/1/viewer/items.list/cmV2aWV3ZWQ/task-1", SessionID: person.SessionID, AuthorityScopes: scopes,
		Audience: "documents", InstallationID: "inst", TTL: time.Minute,
	})
	require.NoError(t, err)
	v := &workcontext.Verifier{Issuer: a.Issuer, Audience: "documents", Keys: map[string]ed25519.PublicKey{a.KeyID: pub},
		Seals: seals, Revisions: a.Revisions, Replay: workcontext.NewMemoryReplayStore(), Grants: workcontext.FixtureGrants(time.Now())}
	parent, err := v.Verify(t.Context(), root)
	require.NoError(t, err)
	token, _, err := a.Child(t.Context(), parent, workcontext.ChildInput{
		PrincipalID: "desk", PrincipalKind: "page", DelegationID: person.SessionID, GrantedScopes: scopes, Audience: "documents",
		OperationBindingID: binding, TTL: time.Minute, ReplayPolicy: workcontext.ReplaySingleUse,
	})
	require.NoError(t, err)
	issue := solutionAppIssue{AppAccess: "team-grants/v1", InstallationID: "inst", Target: "desk", App: "viewer",
		Operation: "items.list", Revision: 1, Digest: "reviewed", Token: token, Organization: person.OrgID}
	issue.Call.Procedure, issue.Call.Input = listCollection, "organization"
	issue.Call.Audience, issue.Call.Binding, issue.Call.Scopes = "documents", "items", []string{"items:read"}
	body, err := json.Marshal(issue)
	require.NoError(t, err)
	return g, appAccounts(t, g, string(body)), module, bearer, issue
}

func TestSolutionAppsRunThroughAuthenticatedHop(t *testing.T) {
	g, accounts, module, bearer, issue := appRunHarness(t)
	face := g.hop.face
	g.hop.face = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.JSONEq(t, `{"organizationId":"`+issue.Organization+`"}`, string(body))
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, listCollection, r.URL.Path)
		require.Empty(t, r.URL.RawQuery)
		require.Len(t, r.Header, 3)
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.Equal(t, "1", r.Header.Get("Connect-Protocol-Version"))
		require.True(t, issue.Token == r.Header.Get(hop.WorkContextKey))
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		face.ServeHTTP(w, r)
	})
	req := appRequest(bearer, appRunJSON)
	req.Header.Set("Cookie", "private")
	req.Header.Set("X-Codefly-App-Actor", "caller")
	req.Header.Set("X-Other", "caller")
	result := appReply(t, g, req, 200)
	require.Equal(t, 1, module.reached)
	require.NotEmpty(t, module.arrived.Get("X-Codefly-Hop-Proof"))
	require.Empty(t, module.arrived.Get("Authorization"))
	require.JSONEq(t, appRunJSON, accounts.lastBody)
	require.JSONEq(t, `{"owner":"`+module.identity.Owner+`","tenant":"`+issue.Organization+`"}`, result)
	require.NotContains(t, result, issue.Token)
	accounts.statusCode, accounts.body = 403, `{"error":"private ticket refusal"}`
	appReply(t, g, appRequest(bearer, appRunJSON), 403)
	require.Equal(t, 2, accounts.calls)
	require.Equal(t, 1, module.reached)
}

func TestSolutionAppsRefuseOlderIssuerAndSwappedAnswersBeforeHop(t *testing.T) {
	g, accounts, module, bearer, issue := appRunHarness(t)
	issued := accounts.body
	face := &faceRecorder{}
	g.hop.face = face
	for name, answer := range map[string]string{
		"old token only":      `{"token":"` + issue.Token + `"}`,
		"missing marker":      strings.Replace(issued, `"appAccess":"team-grants/v1",`, "", 1),
		"old marker":          strings.Replace(issued, "team-grants/v1", "team-grants/v0", 1),
		"swapped app":         strings.Replace(issued, `"viewer"`, `"other"`, 1),
		"swapped operation":   strings.Replace(issued, "items.list", "items.other", 1),
		"swapped install":     strings.Replace(issued, `"inst"`, `"other"`, 1),
		"swapped target":      strings.Replace(issued, `"desk"`, `"other"`, 1),
		"swapped tenant":      strings.Replace(issued, issue.Organization, "other", 1),
		"changed revision":    strings.Replace(issued, `"revision":1`, `"revision":2`, 1),
		"changed digest":      strings.Replace(issued, "reviewed", "other", 1),
		"ambiguous call":      strings.Replace(issued, `"input":`, `"input":"empty","input":`, 1),
		"unexpected argument": strings.Replace(issued, `"input":`, `"body":{},"input":`, 1),
		"wrong audience":      strings.Replace(issued, `"documents"`, `"other"`, 1),
		"wrong binding":       strings.Replace(issued, `"items"`, `"other"`, 1),
		"wrong scope":         strings.Replace(issued, "items:read", "other:read", 1),
		"write scope":         strings.Replace(issued, "items:read", "items:write", 1),
		"wrong input":         strings.Replace(issued, `"input":"organization"`, `"input":"caller"`, 1),
		"unpublished":         strings.Replace(issued, listCollection, listCollection+"Other", 1),
		"host method":         strings.Replace(issued, listCollection, "/host.v1.Host/List", 1),
		"unsafe path":         strings.Replace(issued, listCollection, listCollection+"?q=1", 1),
		"invalid credential":  strings.Replace(issued, issue.Token, "invalid", 1),
		"not a run":           appViewJSON,
	} {
		t.Run(name, func(t *testing.T) {
			accounts.body = answer
			appReply(t, g, appRequest(bearer, appRunJSON), 503)
			require.Zero(t, face.calls)
			require.Zero(t, module.reached)
		})
	}
	accounts.body = issued
	appReply(t, g, appRequest(signValidToken(t, testRegistrationKey), appRunJSON), 503)
	for _, field := range []string{"viewer", "items.list", "reviewed"} {
		accounts.body = strings.Replace(issued, field, "other", 1)
		appReply(t, g, appRequest(bearer, strings.Replace(appRunJSON, field, "other", 1)), 503)
	}
	require.Zero(t, face.calls)
}

func TestSolutionAppsOnlyReturnSafeModuleObjects(t *testing.T) {
	g, accounts, _, bearer, issue := appRunHarness(t)
	accounts.body = strings.Replace(accounts.body, `"input":"organization"`, `"input":"empty"`, 1)
	result := &fakeUpstream{responseHeaders: http.Header{
		"Content-Type": {"application/json"}, "Set-Cookie": {"private"}, "Location": {"/private"},
	}, body: `{"result":9007199254740993}`}
	g.hop.face = result
	require.Equal(t, result.body, appReply(t, g, appRequest(bearer, appRunJSON), 200))
	require.Equal(t, "{}", result.lastBody)
	for _, body := range []string{
		`null`, `[]`, `{}{}`, `{"ok":true,"ok":false}`, `{"token":"private"}`, `{"nested":[{"call":{}}]}`,
		`{"echo":"` + issue.Token + `"}`, `{"echo":"` + bearer + `"}`, `{"echo":"ticket-one"}`,
		`{"echo":"\u0074est-internal-token"}`, `{"echo":"https:\u002f\u002fexample.invalid"}`,
		`{"echo":"` + strings.Repeat("x", appResponseLimit) + `"}`,
	} {
		result.body = body
		appReply(t, g, appRequest(bearer, appRunJSON), 503)
	}
	result.body = `{"private":"upstream error"}`
	result.statusCode = 403
	appReply(t, g, appRequest(bearer, appRunJSON), 403)
	result.statusCode = 307
	appReply(t, g, appRequest(bearer, appRunJSON), 503)
	result.statusCode = 200
	result.responseHeaders.Set("Content-Type", "text/html")
	appReply(t, g, appRequest(bearer, appRunJSON), 503)
	g.hop.face = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"partial":true}`)
		panic(http.ErrAbortHandler)
	})
	appReply(t, g, appRequest(bearer, appRunJSON), 503)
}

func TestSolutionAppsProtectedLegacyBackendAndMCP(t *testing.T) {
	withPublicBase(t, testPublicBase)
	g, _, backend, other, issuer, session := audiencedHarness(t)
	g.authz.apiKey = scopesAPIKeyClient{scopes: []string{"audit:read"}}
	g.personContexts.credential = workloadCredential
	accounts := appAccounts(t, g, `{"protected":true}`)
	actor, err := workloadCredential()
	require.NoError(t, err)
	resource := signResourceToken(t, testRegistrationKey, solutionMCPResource(testPublicBase, "audit"))
	wc := mintWorkContextAudience(t, issuer.kid, issuer.key, solutionRouteAudience("acme.test.audit"))
	const data = "/solutions/audit/data"
	for _, tc := range []struct{ path, bearer, context string }{
		{data, session, ""},
		{data, session, wc},
		{data, "cfly_sk_live_0123456789abcdef", ""},
		{data, resource, ""},
		{"/solutions/audit/mcp/messages", resource, ""},
		{workContextMintProcedure, resource, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.path == workContextMintProcedure {
			req.Method = http.MethodPost
		}
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		if tc.context != "" {
			req.Header.Set(hop.WorkContextKey, tc.context)
		}
		req.Header.Set("Cookie", "private")
		req.Header.Set(appActorHeader, "untrusted")
		before := accounts.calls
		appReply(t, g, req, 403)
		require.Equal(t, before+1, accounts.calls)
		require.Equal(t, "/internal/solution-apps", accounts.lastPath)
		require.JSONEq(t, `{"kind":"check-legacy","target":"audit"}`, accounts.lastBody)
		require.Equal(t, actor, accounts.lastHeaders.Get(appActorHeader))
		require.Equal(t, req.Header.Get("Authorization"), accounts.lastHeaders.Get("Authorization"))
		require.Empty(t, accounts.lastHeaders.Get(hop.WorkContextKey))
		require.Empty(t, accounts.lastHeaders.Get("Cookie"))
		require.Zero(t, issuer.calls)
		require.Zero(t, backend.calls)
	}
	accounts.body = `{"protected":false}`
	mixed := httptest.NewRequest(http.MethodGet, data, nil)
	mixed.Header.Set("Authorization", "Bearer "+session)
	mixed.Header.Set(hop.WorkContextKey, wc)
	appReply(t, g, mixed, 403)
	require.Zero(t, backend.calls)
	req := httptest.NewRequest(http.MethodGet, "/solutions/other/data", nil)
	req.Header.Set("Authorization", "Bearer "+session)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	require.Equal(t, 200, w.Code)
	require.Equal(t, 1, other.calls)
	require.JSONEq(t, `{"kind":"check-legacy","target":"other"}`, accounts.lastBody)
}

func TestSolutionAppsLegacyBrowserRequiresFreshExplicitNegative(t *testing.T) {
	g, issuer, face, bearer := hopBrowserHarness(t)
	accounts := appAccounts(t, g, `{"protected":false}`)
	browser := func() *http.Request {
		r := listCollectionRequest(browserModulePrefix + listCollection)
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("X-Codefly-Internal-Token", "test-internal-token")
		r.Header.Set(browserPageHeader, "desk")
		return r
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, browser())
	require.Equal(t, 200, w.Code)
	require.Equal(t, "desk", issuer.request.GetPageTarget())
	require.JSONEq(t, `{"kind":"check-legacy","target":"desk"}`, accounts.lastBody)
	accounts.body = `{"protected":true}`
	appReply(t, g, browser(), 403)
	untrusted := browser()
	untrusted.Header.Del("X-Codefly-Internal-Token")
	appReply(t, g, untrusted, 403)
	ambiguous := browser()
	ambiguous.Header.Add(browserPageHeader, "other")
	appReply(t, g, ambiguous, 403)
	for _, body := range []string{`{}`, `{"protected":null}`, `{"Protected":false}`, `{"protected":true,"protected":false}`, `{"protected":false,"token":"secret"}`} {
		accounts.body = body
		appReply(t, g, browser(), 503)
	}
	accounts.statusCode = 404
	accounts.body = `{"protected":false}`
	appReply(t, g, browser(), 503)
	delete(g.upstreams, "accounts")
	appReply(t, g, browser(), 503)
	require.Equal(t, 1, issuer.calls)
	require.Equal(t, 1, face.calls)
	g.solutionApps = false
	appReply(t, g, browser(), 503)
	require.Equal(t, 1, face.calls)
}

func TestSolutionAppsDisabledRequiresAccountsForOrdinaryAccess(t *testing.T) {
	g, _, _, bearer := hopBrowserHarness(t)
	accounts := appAccounts(t, g, appViewJSON)
	g.solutionApps = false
	inspect := func(token string, status int, marker string) {
		t.Helper()
		r := appRequest(bearer, appInspectJSON)
		r.Header.Set("X-Codefly-Internal-Token", token)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		require.Equal(t, status, w.Code)
		require.Equal(t, marker, w.Header().Get("X-Codefly-App-Access"))
		require.NotContains(t, w.Body.String(), "reviewed")
	}
	const internal = "test-internal-token"
	inspect("", 401, "")
	inspect(internal, 503, "")
	require.JSONEq(t, appInspectJSON, accounts.lastBody)
	accounts.statusCode = 404
	accounts.body = `{"error":"Not Found"}`
	inspect(internal, 503, "")
	accounts.responseHeaders.Set("X-Codefly-App-Access", "ordinary/v1")
	inspect(internal, 404, "ordinary/v1")
	accounts.responseHeaders.Add("X-Codefly-App-Access", "other")
	inspect(internal, 503, "")
}

func TestSolutionAppsPublicBundlesDoNotInheritAnotherTenantsVeto(t *testing.T) {
	g, _, _, bearer := hopBrowserHarness(t)
	t.Setenv("REDIS_URL", "")
	g.rateLimiter = newInProcessRateLimiter(1)
	t.Cleanup(g.rateLimiter.Stop)
	backend := registerSolutionUpstream(t, g, "audit")
	accounts := appAccounts(t, g, `{"protected":true}`)
	for i, expected := range []int{200, 200, 429} {
		req := httptest.NewRequest(http.MethodGet, "/solutions/audit/assets/index.js", nil)
		if i != 0 {
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Cookie", "private")
			req.Header.Set(appActorHeader, "fake")
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		require.Equal(t, expected, w.Code)
	}
	require.Equal(t, 2, backend.calls)
	require.Empty(t, backend.lastHeaders.Get("Authorization"))
	require.Empty(t, backend.lastHeaders.Get("Cookie"))
	require.Empty(t, backend.lastHeaders.Get(appActorHeader))
	require.Zero(t, accounts.calls)
}

func TestSolutionAppGrantedScopes(t *testing.T) {
	requested := []string{"items:read", "folders:list"}
	items := &basev1.WorkScopeV1{ResourceKind: "items", Actions: []string{"read"}}
	folders := &basev1.WorkScopeV1{ResourceKind: "folders", Actions: []string{"list"}}
	require.False(t, matchesAppScopes(nil, nil))
	require.True(t, matchesAppScopes(requested, []*basev1.WorkScopeV1{folders, items}))
	for name, scopes := range map[string][]*basev1.WorkScopeV1{
		"missing":                     {items},
		"extra":                       {items, folders, {ResourceKind: "other", Actions: []string{"read"}}},
		"unknown with empty action":   {items, folders, {ResourceKind: "other", Actions: []string{""}}},
		"duplicate with empty action": {items, folders, {ResourceKind: "items", Actions: []string{""}}},
		"multiple actions":            {items, {ResourceKind: "folders", Actions: []string{"list", "read"}}},
	} {
		t.Run(name, func(t *testing.T) {
			require.False(t, matchesAppScopes(requested, scopes))
		})
	}
}
