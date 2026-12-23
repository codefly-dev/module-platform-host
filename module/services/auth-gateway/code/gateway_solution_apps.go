package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
)

const (
	solutionAppsPath = "/_solution-apps"
	appActorHeader   = "x-codefly-app-actor"
	appRequestLimit  = 16 << 10
	appResponseLimit = 1 << 20
)

func appJSON(h http.Header) bool {
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && media == "application/json" && len(h.Values("Content-Type")) == 1 && len(h.Values("Content-Encoding")) == 0
}

// Neither upstream's headers, error text nor unexpected status codes are
// browser data. This includes redirects and failures after partial writes.
func appError(w http.ResponseWriter, status int) {
	switch status {
	case 400, 401, 403, 404, 409:
	default:
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Cache-Control", "no-store")
	writeSolutionJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func (g *Gateway) serveSolutionApps(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.EscapedPath() != solutionAppsPath || r.Method != http.MethodPost {
		appError(w, http.StatusNotFound)
		return
	}
	internal := r.Header.Get("X-Codefly-Internal-Token")
	auth := r.Header.Get("Authorization")
	if g.authz == nil || len(r.Header.Values("X-Codefly-Internal-Token")) != 1 || !g.authz.acceptsInternalToken(internal) ||
		len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(auth, "Bearer ") || strings.HasPrefix(auth, "Bearer cfly_sk_") {
		appError(w, http.StatusUnauthorized)
		return
	}
	if !appJSON(r.Header) || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values(hop.WorkContextKey)) != 0 {
		appError(w, http.StatusBadRequest)
		return
	}
	stripAllIdentityHeaders(r)
	checked, err := g.authz.Check(r.Context(), buildCheckRequest(r))
	if refusal, ok := refusalOf(r.Context(), checked, err); !ok {
		appError(w, refusal.httpStatus)
		return
	}
	injectHeaders(r, checked.GetOkResponse().GetHeaders())
	if r.Header.Get("X-Credential-Kind") != credentialKindSession || r.Header.Get("X-Session-Id") == "" ||
		r.Header.Get("X-Org-Id") == "" || r.Header.Get("X-User-Id") == "" || r.Header.Get("X-Act") != "" ||
		r.Header.Get("X-Acting-As-User-Id") != "" || r.Header.Get(clientIDHeader) != "" {
		appError(w, http.StatusForbidden)
		return
	}

	// Apply the normal person and organization budgets. Keep even a limiter
	// refusal inside the same sanitized JSON contract.
	admitted := false
	entry := &RouteEntry{Protected: true, RateLimitClass: edgeRateLimitClassStandardWrite}
	g.rateLimitThenServe(newAppResponse(), r, entry, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		admitted = true
	}))
	if !admitted {
		appError(w, http.StatusServiceUnavailable)
		return
	}
	var q solutionAppRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, appRequestLimit))
	if err != nil || !exactAppJSON(body, &q) || !q.valid() {
		appError(w, http.StatusBadRequest)
		return
	}
	if !g.solutionApps && q.Kind != "inspect" {
		appError(w, http.StatusNotFound)
		return
	}
	if (q.Kind == "run" || q.Kind == "activate") && (g.hop == nil || !g.hop.front.Ready() || g.workContext == nil) {
		appError(w, http.StatusServiceUnavailable)
		return
	}
	actor, ok := g.appActor()
	if !ok {
		appError(w, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), moduleExchangeTimeout)
	defer cancel()
	data, status := g.askSolutionApps(ctx, auth, actor, body)
	if status != http.StatusOK {
		if q.Kind == "inspect" && status == http.StatusNotFound {
			w.Header().Set("X-Codefly-App-Access", "ordinary/v1")
		}
		appError(w, status)
		return
	}
	// A peer with apps enabled can return a view. Never expose it here.
	if !g.solutionApps {
		appError(w, http.StatusServiceUnavailable)
		return
	}
	secrets := []string{internal, strings.TrimPrefix(auth, "Bearer "), actor}
	var answer []byte
	if q.Kind == "run" {
		var issue solutionAppIssue
		if !exactAppJSON(data, &issue) || !issue.matches(q, r.Header.Get("X-Org-Id")) {
			appError(w, http.StatusServiceUnavailable)
			return
		}
		answer, status = g.runSolutionApp(ctx, r.Header, issue)
		if status != http.StatusOK {
			appError(w, status)
			return
		}
		secrets = append(secrets, issue.Token, q.Ticket)
	} else {
		var view solutionAppView
		if !exactAppJSON(data, &view) || !view.valid(q) {
			appError(w, http.StatusServiceUnavailable)
			return
		}
		answer = data
	}
	if !safeAppResult(answer, secrets...) {
		appError(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(answer)
}

func (g *Gateway) appActor() (string, bool) {
	h := g.hop
	if h == nil {
		h = g.personContexts
	}
	if h == nil || h.credential == nil {
		return "", false
	}
	actor, err := h.credential()
	return actor, err == nil && appID(actor)
}

// Use only the SDK-resolved private REST origin. A single RoundTrip neither
// follows redirects nor consults proxy environment variables or a cookie jar.
func (g *Gateway) askSolutionApps(ctx context.Context, auth, actor string, body []byte) ([]byte, int) {
	base := g.upstreams["accounts"]
	if base == nil {
		return nil, http.StatusServiceUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.JoinPath("internal/solution-apps").String(), bytes.NewReader(body))
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(appActorHeader, actor)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := host.HTTPTransport().RoundTrip(req)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	defer func() { _ = res.Body.Close() }()
	if !appJSON(res.Header) {
		return nil, http.StatusServiceUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, appResponseLimit+1))
	if err != nil || len(data) > appResponseLimit {
		return nil, http.StatusServiceUnavailable
	}
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusNotFound && (len(res.Header.Values("X-Codefly-App-Access")) != 1 || res.Header.Get("X-Codefly-App-Access") != "ordinary/v1") {
			return nil, http.StatusServiceUnavailable
		}
		// An old server's route miss must not masquerade as a solution
		// without a signed app declaration.
		var problem struct {
			Error string `json:"error"`
		}
		if !exactAppJSON(data, &problem) || problem.Error == "" {
			return nil, http.StatusServiceUnavailable
		}
		return nil, res.StatusCode
	}
	return data, http.StatusOK
}

// Only an explicit, fresh false allows a legacy route. In particular, an
// old Accounts without this endpoint cannot be mistaken for an ordinary app.
func (g *Gateway) allowLegacySolution(w http.ResponseWriter, ctx context.Context, target string, authorization []string) bool {
	actor, ok := g.appActor()
	if !ok || len(authorization) > 1 {
		appError(w, http.StatusServiceUnavailable)
		return false
	}
	auth := ""
	if len(authorization) == 1 && strings.HasPrefix(authorization[0], "Bearer ") {
		auth = authorization[0]
	}
	body, err := json.Marshal(map[string]string{"kind": "check-legacy", "target": target})
	if err != nil {
		appError(w, http.StatusServiceUnavailable)
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, moduleExchangeTimeout)
	defer cancel()
	data, status := g.askSolutionApps(ctx, auth, actor, body)
	var verdict struct {
		Protected bool `json:"protected"`
	}
	if status != http.StatusOK || !exactAppJSON(data, &verdict) {
		appError(w, http.StatusServiceUnavailable)
		return false
	}
	if verdict.Protected {
		appError(w, http.StatusForbidden)
		return false
	}
	return true
}
