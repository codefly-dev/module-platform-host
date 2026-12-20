package githubconnector_test

import (
	"accounts/pkg/githubconnector"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateReviewedBranch(t *testing.T) {
	cred, key := credentialWithKey(t)
	cred.Binding = "approved-1"
	base, old, tree, commit := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	for _, test := range []struct {
		name  string
		posts int
	}{
		{"success", 3}, {"moved", 2}, {"during-reservation", 2}, {"reserved", 2}, {"replay", 0}, {"read", 0}, {"extra", 0}, {"path", 0}, {"branch", 0}, {"wrong-install", 0}, {"existing", 0}, {"redirect", 1}, {"tree", 1}, {"parent", 2}, {"race", 3}, {"readback", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := githubconnector.BranchPlan{Owner: "org", Repository: "repo", Branch: "review/one", Base: base, Tree: tree, Files: map[string]string{"src/file.py": "text"}}
			cred.Scope = &githubconnector.InstallationScope{Repositories: []string{"repo"}, Permissions: map[string]string{"contents": "write"}}
			switch test.name {
			case "read":
				cred.Scope.Permissions["contents"] = "read"
			case "extra":
				cred.Scope.Permissions["issues"] = "write"
			case "path":
				p.Files[".github/workflows/file.yaml"] = "x"
			case "branch":
				p.Branch = "../main"
			}
			var posts, requests atomic.Int32
			var reserved atomic.Bool
			fake := &fakeGitHub{appPublicKey: &key.PublicKey, appID: cred.AppID, tokenExpiry: time.Now().Add(time.Hour)}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/repos/org/repo/installation":
					id := 789
					if test.name == "wrong-install" {
						id++
					}
					writeJSON(w, 200, map[string]int{"id": id})
					return
				case "/app/installations/789/access_tokens":
					fake.ServeHTTP(w, r)
					return
				}
				assert.Equal(t, "Bearer "+installationTokenValue, r.Header.Get("Authorization"))
				var data map[string]any
				if r.Method == http.MethodPost {
					assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
					posts.Add(1)
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&data))
				}
				if r.Method == http.MethodGet {
					assert.Empty(t, r.Header.Get("Content-Type"))
					assert.Zero(t, r.ContentLength)
				}
				switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/repos/org/repo/git/") {
				case "GET ref/heads/main":
					sha := base
					if (test.name == "moved" && posts.Load() > 0) || (test.name == "during-reservation" && reserved.Load()) {
						sha = old
					}
					writeJSON(w, 200, map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": sha}})
				case "GET ref/heads/review/one":
					if posts.Load() == 0 && test.name != "existing" && test.name != "replay" {
						w.WriteHeader(404)
						return
					}
					sha := commit
					if test.name == "readback" {
						sha = base
					}
					writeJSON(w, 200, map[string]any{"ref": "refs/heads/review/one", "object": map[string]string{"type": "commit", "sha": sha}})
				case "GET commits/" + base:
					writeJSON(w, 200, map[string]any{"sha": base, "tree": map[string]string{"sha": old}})
				case "POST trees":
					assert.Equal(t, old, data["base_tree"])
					assert.Equal(t, []any{map[string]any{"path": "src/file.py", "type": "blob", "mode": "100644", "content": "text"}}, data["tree"])
					if test.name == "redirect" {
						http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
						return
					}
					sha := tree
					if test.name == "tree" {
						sha = old
					}
					writeJSON(w, 201, map[string]string{"sha": sha})
				case "POST commits":
					assert.Equal(t, tree, data["tree"])
					assert.Equal(t, []any{base}, data["parents"])
					parent := base
					if test.name == "parent" {
						parent = old
					}
					writeJSON(w, 201, map[string]any{"sha": commit, "tree": map[string]string{"sha": tree}, "parents": []map[string]string{{"sha": parent}}})
				case "POST refs":
					assert.Equal(t, map[string]any{"ref": "refs/heads/review/one", "sha": commit}, data)
					if test.name == "race" {
						w.WriteHeader(422)
						return
					}
					w.WriteHeader(201)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			defer server.Close()
			conn := githubconnector.NewConnector(githubconnector.WithBaseURL(server.URL))
			auth := githubconnector.BranchAuthorization{BaseBranch: "main", Reserve: func(sha string) error {
				reserved.Store(true)
				require.Equal(t, commit, sha)
				if test.name == "reserved" {
					return context.Canceled
				}
				return nil
			}}
			if test.name == "replay" {
				auth.Reserved = commit
			}
			got, err := conn.CreateReviewedBranch(context.Background(), cred, p, auth)
			require.Equal(t, test.posts, int(posts.Load()))
			if test.name == "success" || test.name == "replay" {
				require.NoError(t, err)
				require.Equal(t, commit, got)
				require.JSONEq(t, `{"repositories":["repo"],"permissions":{"contents":"write"}}`, string(fake.mintBody()))
			} else {
				require.Error(t, err)
				require.Empty(t, got)
			}
			if test.posts == 0 && test.name != "existing" && test.name != "replay" && test.name != "wrong-install" {
				require.Zero(t, requests.Load())
			}
		})
	}
}
