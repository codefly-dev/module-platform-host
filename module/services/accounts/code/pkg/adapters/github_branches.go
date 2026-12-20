package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"accounts/pkg/business"
)

const (
	BranchRequestPath = "/v1/datasource/github/branches:request"
	BranchPublishPath = "/v1/datasource/github/branches:publish"
)

type branchSubmitter interface {
	Submit(context.Context, string, string, business.BranchSubmission, bool) (business.BranchReceipt, error)
}

// NewBranchHandler exposes the two requester operations. Decisions always go
// through ApprovalReviewService under the reviewer's own identity.
func NewBranchHandler(s *business.Service, branches branchSubmitter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || (r.URL.Path != BranchRequestPath && r.URL.Path != BranchPublishPath) {
			http.NotFound(w, r)
			return
		}
		ctx, actor, org, err := authenticateHTTPRequest(s, r)
		if err != nil {
			writeBillingAuthnError(w, r, err)
			return
		}
		if err := requireOrgAdmin(ctx, actor, org); err != nil {
			writeJSONError(w, http.StatusForbidden, "organization administrator required")
			return
		}
		var in business.BranchSubmission
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 12<<20))
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
			writeJSONError(w, http.StatusBadRequest, "invalid branch submission")
			return
		}
		out, err := branches.Submit(ctx, org, actor, in, r.URL.Path == BranchPublishPath)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, out)
		case errors.Is(err, business.ErrBranchPlan):
			writeJSONError(w, http.StatusBadRequest, "invalid branch plan")
		case errors.Is(err, business.ErrBranchDenied):
			writeJSONError(w, http.StatusForbidden, "branch approval unavailable")
		default:
			writeJSONError(w, http.StatusBadGateway, "branch operation could not be verified")
		}
	})
}
