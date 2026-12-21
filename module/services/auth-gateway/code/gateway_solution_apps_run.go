package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// Never treat a token alone as admission. Accounts selects the approved
// read. The browser selects only a ticketed action, never its arguments.
func (issue solutionAppIssue) matches(q solutionAppRequest, organization string) bool {
	return issue.AppAccess == "team-grants/v1" && issue.InstallationID == q.InstallationID &&
		issue.App == q.App && issue.Operation == q.Operation && issue.Revision == *q.Revision &&
		issue.Digest == q.Digest && issue.Organization == organization && appSlug(issue.Target) &&
		appSlug(issue.Call.Binding) && appSlug(issue.Call.Audience)
}

func (g *Gateway) runSolutionApp(ctx context.Context, identity http.Header, issue solutionAppIssue) ([]byte, int) {
	call := issue.Call
	if !g.browserModuleProcedure(call.Procedure) || !appReadMethod.MatchString(call.Procedure) {
		return nil, http.StatusServiceUnavailable
	}
	input := map[string]string{}
	switch call.Input {
	case "organization":
		input["organizationId"] = issue.Organization
	case "empty":
	default:
		return nil, http.StatusServiceUnavailable
	}
	body, err := json.Marshal(input)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, call.Procedure, bytes.NewReader(body))
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	module, err := g.hop.moduleFor(req)
	if err != nil || module != call.Audience {
		return nil, http.StatusServiceUnavailable
	}
	// A matching HTTP template alone is not a Connect publication.
	route, method, err := g.hop.routes.Resolve(module, "http", "POST "+call.Procedure)
	if err != nil || route.Transport != "connect" || method != call.Procedure || !g.matchesAppToken(ctx, identity, issue) {
		return nil, http.StatusServiceUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set(hop.WorkContextKey, issue.Token)
	result := newAppResponse()
	result.capture(g.hop.face, req)
	if result.status != http.StatusOK {
		return nil, result.status
	}
	if !appJSON(result.header) {
		return nil, http.StatusServiceUnavailable
	}
	return result.body.Bytes(), http.StatusOK
}

// Inspect without consuming. The hop still checks the exact method with
// Authority, which owns app task identity, live membership and revocation.
func (g *Gateway) matchesAppToken(ctx context.Context, identity http.Header, issue solutionAppIssue) bool {
	if issue.Token == "" || len(issue.Call.Scopes) == 0 {
		return false
	}
	verified, err := g.workContext.Inspect(ctx, issue.Token, issue.Call.Audience)
	if err != nil || verified.InstallationID() != issue.InstallationID || verified.TenantID() != issue.Organization {
		return false
	}
	// The experimental issuer's signed solution-app:v1 task binds even two
	// apps sharing a procedure and binding. Refuse a matching JSON envelope
	// wrapped around another app's valid token.
	task := strings.SplitN(verified.TaskID(), "/", 6)
	if len(task) != 6 || task[0] != "solution-app:v1" || task[1] != strconv.FormatUint(issue.Revision, 10) ||
		task[2] != issue.App || task[3] != issue.Operation || task[4] != base64.RawURLEncoding.EncodeToString([]byte(issue.Digest)) || task[5] == "" {
		return false
	}
	decoded, err := workcontext.Decode(issue.Token)
	if err != nil {
		return false
	}
	wc := decoded.Context()
	chain := wc.GetActorChain()
	if wc.GetSeal().GetInstallationRevision() < issue.Revision || wc.GetOrganizationId() != issue.Organization ||
		wc.GetOwnerPrincipalKind() != "human" || len(chain) != 1 || chain[0].GetPrincipalId() != issue.Target ||
		wc.GetOwnerPrincipalId() != identity.Get("X-User-Id") || wc.GetParentSessionId() != identity.Get("X-Session-Id") ||
		wc.GetReplayPolicy() != workcontext.ReplaySingleUse || chain[0].GetPrincipalKind() != decide.PageActor ||
		wc.GetOperationBinding().GetBindingId() != issue.Organization+"/"+issue.Target+"/"+issue.Call.Binding {
		return false
	}
	return matchesAppScopes(issue.Call.Scopes, chain[0].GetGrantedScopes())
}

func matchesAppScopes(requested []string, granted []*basev1.WorkScopeV1) bool {
	if len(requested) == 0 || len(requested) != len(granted) {
		return false
	}
	want := make(map[string]string, len(requested))
	for _, raw := range requested {
		kind, action, _ := strings.Cut(raw, ":")
		if !appScope.MatchString(raw) || want[kind] != "" {
			return false
		}
		want[kind] = action
	}
	for _, scope := range granted {
		action, ok := want[scope.GetResourceKind()]
		if !ok || len(scope.GetActions()) != 1 || action != scope.GetActions()[0] {
			return false
		}
		delete(want, scope.GetResourceKind())
	}
	return len(want) == 0
}

// Buffer one bounded unary reply. No private headers or partial responses
// can reach the caller while the status, media type and body are undecided.
type appResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newAppResponse() *appResponse {
	return &appResponse{header: make(http.Header)}
}

// ReverseProxy aborts the HTTP stream on a truncated upstream body. This
// writer has not committed any bytes, so it can still give a JSON refusal.
func (w *appResponse) capture(face http.Handler, r *http.Request) {
	defer func() {
		if failure := recover(); failure != nil {
			if failure != http.ErrAbortHandler {
				panic(failure)
			}
			w.status = http.StatusServiceUnavailable
		}
	}()
	face.ServeHTTP(w, r)
}

func (w *appResponse) Header() http.Header { return w.header }

func (w *appResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *appResponse) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.body.Len()+len(p) > appResponseLimit {
		w.status = http.StatusServiceUnavailable
	}
	if w.status != http.StatusOK {
		return len(p), nil
	}
	return w.body.Write(p)
}

// Inspect decoded strings, including escaped echoes of a credential. Return
// the original object bytes so module identifiers and numbers stay exact.
func safeAppResult(body []byte, secrets ...string) bool {
	value := jsontext.Value(body)
	if value.Kind() != '{' || !value.IsValid() {
		return false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	for {
		token, err := dec.ReadToken()
		if err != nil {
			return err == io.EOF
		}
		if token.Kind() != '"' {
			continue
		}
		s := token.String()
		for _, secret := range secrets {
			if secret != "" && strings.Contains(s, secret) {
				return false
			}
		}
		lower := strings.ToLower(s)
		if strings.Contains(lower, "://") || strings.Contains(lower, "bearer ") {
			return false
		}
		if kind, n := dec.StackIndex(dec.StackDepth()); kind == '{' && n%2 == 1 {
			if strings.HasPrefix(lower, "x-codefly-") {
				return false
			}
			switch strings.ReplaceAll(strings.ReplaceAll(lower, "-", ""), "_", "") {
			case "token", "accesstoken", "refreshtoken", "internaltoken", "authorization", "cookie", "cookies",
				"credential", "credentials", "password", "secret", "workcontext", "header", "headers", "appaccess",
				"call", "calls", "procedure", "url", "urls", "uri", "audience", "binding", "scope", "scopes":
				return false
			}
		}
	}
}
