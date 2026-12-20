package githubconnector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// BranchPlan describes a reviewed transition from a base commit to an exact
// Git tree. Files are regular UTF-8 blobs relative to the repository root.
type BranchPlan struct {
	Owner      string            `json:"owner"`
	Repository string            `json:"repository"`
	Branch     string            `json:"branch"`
	Base       string            `json:"base"`
	Tree       string            `json:"tree"`
	Files      map[string]string `json:"files"`
}

var gitID = regexp.MustCompile("^[0-9a-f]{40}$")
var gitSegment = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")

func validSegments(path string) bool {
	for _, s := range strings.Split(path, "/") {
		if !gitSegment.MatchString(s) || strings.Contains(s, "..") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ".lock") {
			return false
		}
	}
	return true
}

type branchBlob struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Type    string `json:"type"`
	Mode    string `json:"mode"`
}

func (p BranchPlan) blobs(cred AppCredential) ([]branchBlob, error) {
	s := cred.Scope
	if strings.TrimSpace(cred.Binding) == "" || s == nil || len(s.Repositories) != 1 || s.Repositories[0] != p.Repository || s.Permissions["contents"] != "write" {
		return nil, errors.New("requires a single repository write binding")
	}
	for k, v := range s.Permissions {
		if k != "contents" && (k != "metadata" || v != "read") {
			return nil, errors.New("unexpected write binding permissions")
		}
	}
	if !gitSegment.MatchString(p.Owner) || !gitSegment.MatchString(p.Repository) || !validSegments(p.Branch) || !gitID.MatchString(p.Base) || !gitID.MatchString(p.Tree) || len(p.Files) == 0 || len(p.Files) > 256 {
		return nil, errors.New("invalid branch plan")
	}
	var blobs []branchBlob
	size := 0
	for path, content := range p.Files {
		size += len(path) + len(content)
		if size > 8<<20 || !validSegments(path) || !utf8.ValidString(content) || strings.ContainsRune(content, 0) {
			return nil, errors.New("invalid branch file")
		}
		blobs = append(blobs, branchBlob{path, content, "blob", "100644"})
	}
	sort.Slice(blobs, func(i, j int) bool { return blobs[i].Path < blobs[j].Path })
	return blobs, nil
}

type gitObject struct {
	SHA string `json:"sha"`
}
type gitCommit struct {
	gitObject
	Tree    gitObject   `json:"tree"`
	Parents []gitObject `json:"parents"`
}
type gitRef struct {
	Ref    string `json:"ref"`
	Object struct {
		SHA  string `json:"sha"`
		Type string `json:"type"`
	} `json:"object"`
}

// BranchAuthorization binds a reviewed plan to its base ref and a durable
// one-shot publication. A previous reservation permits readback only.
type BranchAuthorization struct {
	BaseBranch string
	Reserved   string
	Reserve    func(string) error
}

// Validate checks the plan before it enters the approval store.
func (p BranchPlan) Validate(cred AppCredential, baseBranch string) error {
	if !validSegments(baseBranch) || strings.EqualFold(baseBranch, p.Branch) {
		return errors.New("invalid base branch")
	}
	_, err := p.blobs(cred)
	return err
}

// CreateReviewedBranch never updates a ref. Persist the verified commit
// before sending the only create request this approval can authorize.
func (c *Connector) CreateReviewedBranch(ctx context.Context, cred AppCredential, p BranchPlan, auth BranchAuthorization) (string, error) {
	if err := p.Validate(cred, auth.BaseBranch); err != nil {
		return "", err
	}
	if auth.Reserve == nil || (auth.Reserved != "" && !gitID.MatchString(auth.Reserved)) {
		return "", errors.New("invalid publication reservation")
	}
	blobs, err := p.blobs(cred)
	if err != nil {
		return "", err
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	api := NewConnector(WithBaseURL(c.baseURL), WithClock(c.now))
	api.httpClient = &client
	id, err := api.FindRepositoryInstallation(ctx, cred, p.Owner, p.Repository)
	if err != nil {
		return "", err
	}
	if id != cred.InstallationID {
		return "", errors.New("repository installation differs from binding")
	}
	token, err := api.MintInstallationToken(ctx, cred)
	if err != nil {
		return "", err
	}
	prefix := c.baseURL + "/repos/" + p.Owner + "/" + p.Repository + "/git/"
	call := func(path string, data, out any) error {
		method := http.MethodGet
		var body bytes.Buffer
		if data != nil {
			method = http.MethodPost
			if err := json.NewEncoder(&body).Encode(data); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, prefix+path, &body)
		if err != nil {
			return err
		}
		setGitHubHeaders(req)
		req.Header.Set("Authorization", "Bearer "+token.Token)
		if data != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return api.do(req, out)
	}
	refPath := "ref/heads/" + p.Branch
	ref := "refs/heads/" + p.Branch
	verify := func(sha string) (string, error) {
		var got gitRef
		if err := call(refPath, nil, &got); err != nil {
			return "", fmt.Errorf("verify ref: %w", err)
		}
		if got.Ref != ref || got.Object.Type != "commit" || got.Object.SHA != sha {
			return "", errors.New("ref differs from reserved commit")
		}
		return sha, nil
	}
	if auth.Reserved != "" {
		return verify(auth.Reserved)
	}
	checkBase := func() error {
		var got gitRef
		if err := call("ref/heads/"+auth.BaseBranch, nil, &got); err != nil {
			return err
		}
		if got.Ref != "refs/heads/"+auth.BaseBranch || got.Object.Type != "commit" || got.Object.SHA != p.Base {
			return errors.New("base branch differs from review")
		}
		return nil
	}
	if err := checkBase(); err != nil {
		return "", err
	}
	if err := call(refPath, nil, nil); !IsNotFound(err) {
		if err == nil {
			return "", errors.New("branch already exists")
		}
		return "", err
	}
	var base gitCommit
	if err := call("commits/"+p.Base, nil, &base); err != nil {
		return "", err
	}
	if base.SHA != p.Base || !gitID.MatchString(base.Tree.SHA) || base.Tree.SHA == p.Tree {
		return "", errors.New("unexpected base or unchanged tree")
	}
	var tree gitObject
	if err := call("trees", map[string]any{"base_tree": base.Tree.SHA, "tree": blobs}, &tree); err != nil {
		return "", err
	}
	if tree.SHA != p.Tree {
		return "", errors.New("created tree differs from review")
	}
	var commit gitCommit
	if err := call("commits", map[string]any{"message": "Apply reviewed changes", "parents": []string{p.Base}, "tree": p.Tree}, &commit); err != nil {
		return "", err
	}
	if !gitID.MatchString(commit.SHA) || commit.Tree.SHA != p.Tree || len(commit.Parents) != 1 || commit.Parents[0].SHA != p.Base {
		return "", errors.New("commit differs from review")
	}
	if err := checkBase(); err != nil {
		return "", err
	}
	if err := auth.Reserve(commit.SHA); err != nil {
		return "", err
	}
	// Reservation can block behind another transaction. GitHub's create-ref
	// operation cannot atomically test a different ref.
	if err := checkBase(); err != nil {
		return "", err
	}
	if err := call("refs", map[string]string{"ref": ref, "sha": commit.SHA}, nil); err != nil {
		return "", fmt.Errorf("create branch: %w", err)
	}
	return verify(commit.SHA)
}
