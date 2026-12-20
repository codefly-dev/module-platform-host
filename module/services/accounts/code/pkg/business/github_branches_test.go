package business_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"accounts/pkg/business"
	"accounts/pkg/githubconnector"

	"github.com/stretchr/testify/require"
)

func (f *approvalEngineStore) ReserveBranchCommit(_ context.Context, org, id, sha string) error {
	r := f.requests[id]
	if r.OrgID != org || r.ResumeRef.BranchCommit != "" {
		return business.ErrBranchDenied
	}
	r.ResumeRef.BranchCommit = sha
	return nil
}

func TestGitHubBranchBinding(t *testing.T) {
	s, store := newApprovalService(t)
	ctx := context.Background()
	var requests, creates atomic.Int32
	base, old, tree, commit := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var body any
		switch r.URL.Path {
		case "/repos/org/repo/installation":
			body = map[string]int{"id": 789}
		case "/app/installations/789/access_tokens":
			body = map[string]any{"token": "example", "expires_at": time.Now().Add(time.Hour)}
		case "/repos/org/repo/git/ref/heads/main":
			body = map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": base}}
		case "/repos/org/repo/git/ref/heads/review/one":
			if creates.Load() == 0 {
				w.WriteHeader(404)
				return
			}
			body = map[string]any{"ref": "refs/heads/review/one", "object": map[string]string{"type": "commit", "sha": commit}}
		case "/repos/org/repo/git/commits/" + base:
			body = map[string]any{"sha": base, "tree": map[string]string{"sha": old}}
		case "/repos/org/repo/git/trees":
			body = map[string]string{"sha": tree}
		case "/repos/org/repo/git/commits":
			body = map[string]any{"sha": commit, "tree": map[string]string{"sha": tree}, "parents": []map[string]string{{"sha": base}}}
		case "/repos/org/repo/git/refs":
			creates.Add(1)
			w.WriteHeader(502)
			return
		default:
			t.Errorf("unexpected %s", r.URL.Path)
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer server.Close()
	s.SetGitHubConnector(githubconnector.NewConnector(githubconnector.WithBaseURL(server.URL)))
	org, actor, reviewer := business.NewIDString(), business.NewIDString(), business.NewIDString()
	config, err := json.Marshal(map[string]string{
		"id": business.NewIDString(), "org_id": org, "requester": actor, "reviewer": reviewer,
		"app_id": "123", "installation_id": "789", "owner": "org", "repository": "repo", "branch_prefix": "review/", "base_branch": "main",
	})
	require.NoError(t, err)
	key := testAppKeyPEM(t)
	off, err := s.GitHubBranchBinding("", "")
	require.NoError(t, err)
	require.Nil(t, off)
	_, err = s.GitHubBranchBinding(string(config), "")
	require.Error(t, err)
	_, err = s.GitHubBranchBinding(strings.ReplaceAll(string(config), reviewer, actor), key)
	require.Error(t, err)
	g, err := s.GitHubBranchBinding(string(config), key)
	require.NoError(t, err)
	in := business.BranchSubmission{Revision: strings.Repeat("e", 64), Plan: githubconnector.BranchPlan{
		Owner: "org", Repository: "repo", Branch: "review/one", Base: base, Tree: tree, Files: map[string]string{"src/file.py": "private text"},
	}}
	_, err = g.Submit(ctx, org, reviewer, in, false)
	require.ErrorIs(t, err, business.ErrBranchDenied)
	out, err := g.Submit(ctx, org, actor, in, false)
	require.NoError(t, err)
	r := store.requests[out.ApprovalID]
	record, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(record), "private text")
	in.ApprovalID, in.SubjectHash = out.ApprovalID, out.SubjectHash
	publish := func() (business.BranchReceipt, error) { return g.Submit(ctx, org, actor, in, true) }
	_, err = publish()
	require.ErrorIs(t, err, business.ErrBranchDenied)
	_, err = s.DecideReviewedApproval(ctx, org, out.ApprovalID, business.DecideInput{
		Decider: reviewer, Decision: business.DecisionApprove, ExpectedSubjectHash: out.SubjectHash,
	})
	require.NoError(t, err)
	_, err = g.Submit(ctx, business.NewIDString(), actor, in, true)
	require.ErrorIs(t, err, business.ErrBranchDenied)
	in.Plan.Files["src/file.py"] = "changed"
	_, err = publish()
	require.ErrorIs(t, err, business.ErrBranchDenied)
	in.Plan.Files["src/file.py"] = "private text"
	mode := r.ResumeRef.Mode
	r.ResumeRef.Mode = ""
	_, err = publish()
	require.ErrorIs(t, err, business.ErrBranchDenied)
	r.ResumeRef.Mode = mode
	require.Zero(t, requests.Load())
	_, err = publish()
	require.Error(t, err)
	require.Equal(t, commit, r.ResumeRef.BranchCommit)
	expired := time.Now().Add(-time.Minute)
	r.ExpiresAt = &expired
	result, err := publish()
	require.NoError(t, err)
	require.Equal(t, commit, result.Commit)
	require.EqualValues(t, 1, creates.Load())
}
