package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGeneratedRESTSurfaceAndExtensions(t *testing.T) {
	generated, err := LoadRESTRoutesFromCatalog()
	require.NoError(t, err)

	paths := make(map[string]*RouteEntry, len(generated))
	publicCount := 0
	for _, entry := range generated {
		paths[entry.Method+" "+entry.Path] = entry
		require.NotEmpty(t, entry.Procedure)
		require.NotEmpty(t, entry.PolicySHA256)
		if !entry.Protected {
			publicCount++
		}
	}
	// A route becoming public is the thing this number exists to catch, so it
	// stays a literal — there is no exhaustive inventory here to derive it from,
	// only the spot checks below. It moved 18 → 19 for exactly one route, and
	// that route is named immediately after, so the figure is anchored to a
	// claim rather than floating free.
	require.Equal(t, 19, publicCount)
	// GetProviderSignOut: public like the JWKS, because everything it answers
	// with is already public (the deployment's client id, its registered
	// post-logout redirect), and because a client asks for it around a sign-out
	// — when the bearer it would otherwise present is the one just revoked.
	require.NotNil(t, paths["POST /v1/auth/provider-sign-out"])
	require.False(t, paths["POST /v1/auth/provider-sign-out"].Protected)
	require.NotNil(t, paths["GET /v1/.well-known/service-info"])
	require.NotNil(t, paths["GET /v1/public/plans"])
	require.False(t, paths["GET /v1/public/plans"].Protected)
	require.NotNil(t, paths["GET /v1/acquisition"])
	require.False(t, paths["GET /v1/acquisition"].Protected)
	require.NotNil(t, paths["POST /v1/waitlist"])
	require.False(t, paths["POST /v1/waitlist"].Protected)
	require.False(t, paths["POST /v1/invitations:inspect"].Protected)
	require.True(t, paths["POST /v1/invitations:inspect-id"].Protected)
	require.NotNil(t, paths["GET /v1/platform/jobs/operations"])
	require.True(t, paths["GET /v1/platform/jobs/operations"].Protected)
	require.NotNil(t, paths["GET /v1/platform/jobs/{job_id}"])
	require.True(t, paths["GET /v1/platform/jobs/{job_id}"].Protected)
	require.NotNil(t, paths["POST /v1/platform/jobs/{source_job_id}:replay"])
	require.True(t, paths["POST /v1/platform/jobs/{source_job_id}:replay"].Protected)
	require.NotNil(t, paths["POST /v1/work-contexts:exchange-audience"])
	require.True(t, paths["POST /v1/work-contexts:exchange-audience"].Protected)
	require.NotNil(t, paths["GET /v1/organizations/{organization_id}/usage"])
	require.True(t, paths["GET /v1/organizations/{organization_id}/usage"].Protected)
	require.NotNil(t, paths["GET /v1/organizations/{organization_id}/usage/{meter}/history"])
	require.True(t, paths["GET /v1/organizations/{organization_id}/usage/{meter}/history"].Protected)
	require.Nil(t, paths["POST /v1/permissions:check"])
	require.False(t, paths["POST /v1/users"].Protected)

	// Every explicit extension, and whether the full ext_authz bearer path runs
	// for it. The loop below consumes each entry and the emptiness check after
	// it refuses one this map does not name, so the map IS the inventory —
	// which is why the length assertion derives from it rather than naming a
	// number. A pinned literal is the shape where two branches each add a route
	// and each bump the same figure, and the merge of both is a count that is
	// silently wrong while every test is green.
	wantExtensions := map[string]bool{
		"POST /v1/datasource/github/branches:request":    true,
		"POST /v1/datasource/github/branches:publish":    true,
		"POST /v1/auth/backchannel-logout":               false,
		"POST /v1/billing/webhook":                       false,
		"POST /v1/email/webhook/resend":                  false,
		"POST /v1/datasource/github/webhook/{source_id}": false,
		"POST /v1/datasource/github/app/webhook":         false,
		"GET /v1/status":                                 false,
		"POST /v1/billing/checkout":                      true,
		"POST /v1/billing/free-plan":                     true,
		"POST /v1/billing/portal":                        true,
		"GET /v1/subscriptions/stream":                   true,
		"GET /v1/oauth2/authorization-server":            false,
		"POST /v1/oauth2/authorize/validate":             false,
		"POST /v1/oauth2/token":                          false,
		"POST /v1/oauth2/authorize/grant":                true,
	}

	extensions, err := LoadRESTExtensionsFromDir(context.Background(), DefaultRoutingDir())
	require.NoError(t, err)
	require.Len(t, extensions, len(wantExtensions))
	for _, entry := range extensions {
		require.Empty(t, entry.Procedure)
		// The upstream key is derived from the folder's {module, service}
		// identity (routing/rest/host/accounts), not a hardcoded
		// constant. It must resolve to the "accounts" upstream key, or these
		// routes would proxy to an unconfigured upstream at runtime.
		require.Equal(t, "accounts", entry.Service, "extension %s %s", entry.Method, entry.Path)
		protected, exists := wantExtensions[entry.Method+" "+entry.Path]
		require.True(t, exists, "unexpected extension %s %s", entry.Method, entry.Path)
		require.Equal(t, protected, entry.Protected)
		delete(wantExtensions, entry.Method+" "+entry.Path)
	}
	require.Empty(t, wantExtensions)

	all, err := LoadAllRESTRoutes(context.Background(), DefaultRoutingDir())
	require.NoError(t, err)
	matcher := NewRouteMatcher(all, nil)
	require.NotNil(t, matcher.MatchREST(http.MethodPost, "/v1/platform/jobs/job-123:replay"))
	require.Nil(t, matcher.MatchREST(http.MethodPost, "/v1/platform/jobs/:replay"))
	require.Nil(t, matcher.MatchREST(http.MethodPost, "/v1/platform/jobs/job-123:other"))
	require.Nil(t, matcher.MatchREST(http.MethodPost, "/v1/auth/magic-link"))
	require.Equal(t, "/v1/datasource/github/app/webhook", matcher.MatchREST(http.MethodPost, "/v1/datasource/github/app/webhook").Path)
	require.Equal(t, "/v1/datasource/github/webhook/{source_id}", matcher.MatchREST(http.MethodPost, "/v1/datasource/github/webhook/source-1").Path)
	require.Nil(t, matcher.MatchREST(http.MethodPost, "/v1/datasource/github/webhook/"))
	require.Nil(t, matcher.MatchREST(http.MethodPost, "/v1/permissions:check"))
	require.Equal(t, "/v1/status", matcher.MatchREST(http.MethodGet, "/v1/status").Path)
	require.False(t, matcher.MatchREST(http.MethodGet, "/v1/status").Protected)
	// The back-channel logout receiver is routed, unprotected (the provider's
	// signed logout token is the credential, and it holds no session here), and
	// does not shadow the transcoded `/v1/auth/logout` beside it.
	require.Equal(t, "/v1/auth/backchannel-logout",
		matcher.MatchREST(http.MethodPost, "/v1/auth/backchannel-logout").Path)
	require.False(t, matcher.MatchREST(http.MethodPost, "/v1/auth/backchannel-logout").Protected)
	require.NotNil(t, matcher.MatchREST(http.MethodPost, "/v1/auth/logout"))
	require.Empty(t, matcher.MatchREST(http.MethodPost, "/v1/auth/backchannel-logout").Procedure)
	require.NotEmpty(t, matcher.MatchREST(http.MethodPost, "/v1/auth/logout").Procedure)
}

func TestRESTExtensionsRejectDescriptorRoutesAndDisabledEntries(t *testing.T) {
	tests := []struct {
		name    string
		route   string
		wantErr string
	}{
		{
			name: "descriptor collision",
			route: `path: /v1
routes:
  - path: /v1/users
    method: POST
    extension:
      exposed: true
      protected: false
`,
			wantErr: "collides with generated descriptor procedure",
		},
		{
			name: "disabled extension",
			route: `path: /v1
routes:
  - path: /v1/disabled
    method: POST
    extension:
      exposed: false
      protected: true
`,
			wantErr: "must set exposed=true",
		},
		{
			// A misspelled class must not fall back to the generic budget: the
			// yaml would read as a declared class while enforcing nothing, which
			// is the silent half of every rate-limit defect.
			name: "unknown rate-limit class",
			route: `path: /v1
routes:
  - path: /v1/mistyped
    method: POST
    extension:
      exposed: true
      protected: false
      rate-limit-class: RATE_LIMIT_CLASS_WEBOOK
`,
			wantErr: `unknown rate-limit-class "RATE_LIMIT_CLASS_WEBOOK"`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "saas-starter", "api")
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "test.rest.codefly.yaml"), []byte(test.route), 0o600))

			_, err := LoadRESTExtensionsFromDir(context.Background(), filepath.Dir(filepath.Dir(dir)))
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}
