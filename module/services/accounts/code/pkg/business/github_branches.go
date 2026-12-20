package business

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"accounts/pkg/githubconnector"

	"github.com/google/uuid"
)

const branchMode = "github.branch.v1"

var (
	ErrBranchDenied = errors.New("branch review or binding unavailable")
	ErrBranchPlan   = errors.New("invalid branch plan")
	branchRevision  = regexp.MustCompile("^[a-f0-9]{64}$")
	branchNumericID = regexp.MustCompile("^[1-9][0-9]*$")
)

type branchBinding struct {
	ID           string `json:"id"`
	Org          string `json:"org_id"`
	Requester    string `json:"requester"`
	Reviewer     string `json:"reviewer"`
	App          string `json:"app_id"`
	Installation string `json:"installation_id"`
	Owner        string `json:"owner"`
	Repo         string `json:"repository"`
	BaseBranch   string `json:"base_branch"`
	Prefix       string `json:"branch_prefix"`
}

type GitHubBranches struct {
	s    *Service
	b    branchBinding
	cred githubconnector.AppCredential
}

// GitHubBranchBinding resolves a deployment-selected write grant. No source
// credential, tenant-supplied App or caller-selected installation is accepted.
func (s *Service) GitHubBranchBinding(raw, key string) (*GitHubBranches, error) {
	if raw == "" && key == "" {
		return nil, nil
	}
	var b branchBinding
	invalid := errors.New("invalid GitHub branch write binding")
	if json.Unmarshal([]byte(raw), &b) != nil || b.Requester == b.Reviewer ||
		!branchNumericID.MatchString(b.App) || b.App == s.githubAppID || !branchNumericID.MatchString(b.Installation) ||
		b.Owner == "" || b.Repo == "" || b.BaseBranch == "" || b.Prefix == "/" || !strings.HasSuffix(b.Prefix, "/") {
		return nil, invalid
	}
	for _, id := range []string{b.ID, b.Org, b.Requester, b.Reviewer} {
		u, err := uuid.Parse(id)
		if err != nil || u == uuid.Nil || u.String() != id {
			return nil, invalid
		}
	}
	cred := githubconnector.AppCredential{
		AppID: b.App, InstallationID: b.Installation, Binding: b.ID, PrivateKeyPEM: key,
		Scope: &githubconnector.InstallationScope{Repositories: []string{b.Repo}, Permissions: map[string]string{"contents": "write"}},
	}
	if cred.Validate() != nil || s.githubConnector == nil {
		return nil, invalid
	}
	return &GitHubBranches{s: s, b: b, cred: cred}, nil
}

type BranchSubmission struct {
	Revision    string                     `json:"revision"`
	Plan        githubconnector.BranchPlan `json:"plan"`
	ApprovalID  string                     `json:"approval_id,omitempty"`
	SubjectHash string                     `json:"subject_hash,omitempty"`
}

type BranchReceipt struct {
	ApprovalID  string `json:"approval_id,omitempty"`
	SubjectHash string `json:"subject_hash,omitempty"`
	Commit      string `json:"commit,omitempty"`
}

// Submit creates a review or resumes it as the original requester. Only
// digests and paths enter the approval record. Rebuild them on every callback.
func (g *GitHubBranches) Submit(ctx context.Context, org, actor string, in BranchSubmission, publish bool) (BranchReceipt, error) {
	var empty BranchReceipt
	b, p := g.b, in.Plan
	if org != b.Org || actor != b.Requester || p.Owner != b.Owner || p.Repository != b.Repo || !strings.HasPrefix(p.Branch, b.Prefix) {
		return empty, ErrBranchDenied
	}
	if !branchRevision.MatchString(in.Revision) || p.Validate(g.cred, b.BaseBranch) != nil {
		return empty, ErrBranchPlan
	}
	files := make(map[string]any, len(p.Files))
	for path, content := range p.Files {
		sum := sha256.Sum256([]byte(content))
		files[path] = hex.EncodeToString(sum[:])
	}
	subject := map[string]any{
		"operation": branchMode, "binding": b.ID, "org_id": org, "requester": actor, "reviewer": b.Reviewer,
		"app_id": b.App, "installation_id": b.Installation, "owner": b.Owner, "repository": b.Repo,
		"base_branch": b.BaseBranch, "base": p.Base, "branch": p.Branch, "tree": p.Tree,
		"revision": in.Revision, "files_sha256": files,
	}
	hash, err := ApprovalSubjectHash(subject)
	if err != nil {
		return empty, err
	}
	if !publish {
		if in.ApprovalID != "" || in.SubjectHash != "" {
			return empty, ErrBranchPlan
		}
		expiry := time.Now().Add(time.Hour)
		id, err := g.s.CreateApprovalRequest(ctx, &CreateApprovalRequestInput{
			OrgID: org, Resource: "github.branch", Action: "create", Subject: subject, RequestedBy: actor,
			Policy: ApprovalPolicy{ApproverSet: []string{b.Reviewer}}, ExpiresAt: &expiry,
			ResumeRef: ResumeRef{Mode: branchMode},
		})
		if err != nil {
			return empty, err
		}
		return BranchReceipt{ApprovalID: id, SubjectHash: hash}, nil
	}
	if uuid.Validate(in.ApprovalID) != nil || in.SubjectHash != hash {
		return empty, ErrBranchDenied
	}
	review, err := g.s.ReviewApproval(ctx, org, in.ApprovalID, actor)
	if err != nil {
		var se *StoreError
		if errors.As(err, &se) && (se.StoreErrorType == ErrTypeNotFound || se.StoreErrorType == ErrTypePermission) {
			return empty, ErrBranchDenied
		}
		return empty, err
	}
	r := review.Request
	if r.OrgID != org || r.RequestedBy != actor || r.Resource != "github.branch" || r.Action != "create" ||
		r.ResumeRef.Mode != branchMode || review.SubjectHash != hash || r.State != ApprovalApproved ||
		r.ExpiresAt == nil || (r.ResumeRef.BranchCommit == "" && !time.Now().Before(*r.ExpiresAt)) || len(review.Decisions) != 1 ||
		review.Decisions[0].Decider != b.Reviewer || review.Decisions[0].Decision != DecisionApprove {
		return empty, ErrBranchDenied
	}
	store, ok := g.s.store.(interface {
		ReserveBranchCommit(context.Context, string, string, string) error
	})
	if !ok {
		return empty, errors.New("branch reservation unavailable")
	}
	auth := githubconnector.BranchAuthorization{BaseBranch: b.BaseBranch, Reserved: r.ResumeRef.BranchCommit,
		Reserve: func(sha string) error {
			return g.s.store.As(Identity{OrgID: org, UserID: actor}).Within(ctx, func(ctx context.Context) error {
				return store.ReserveBranchCommit(ctx, org, r.ID, sha)
			})
		},
	}
	commit, err := g.s.githubConnector.CreateReviewedBranch(ctx, g.cred, p, auth)
	if err != nil {
		return empty, fmt.Errorf("publish reviewed branch: %w", err)
	}
	return BranchReceipt{Commit: commit}, nil
}
