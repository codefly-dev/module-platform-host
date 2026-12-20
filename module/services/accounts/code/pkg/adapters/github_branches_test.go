package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/stretchr/testify/require"
)

type branchStub struct {
	t       *testing.T
	calls   int
	fixture map[string]json.RawMessage
}

func (b *branchStub) Submit(_ context.Context, org, actor string, in business.BranchSubmission, publish bool) (business.BranchReceipt, error) {
	b.calls++
	require.Equal(b.t, billingOrgID, org)
	require.Equal(b.t, billingUserID, actor)
	req, res := "request", "requested"
	if publish {
		req, res = "publish", "published"
	}
	data, err := json.Marshal(in)
	require.NoError(b.t, err)
	require.JSONEq(b.t, string(b.fixture[req]), string(data))
	var out business.BranchReceipt
	require.NoError(b.t, json.Unmarshal(b.fixture[res], &out))
	return out, nil
}

func TestBranchHandler(t *testing.T) {
	store := &billingAuthorizationStore{members: []*gen.OrgMembership{{UserId: billingUserID, Role: gen.OrgRole_ORG_ROLE_ADMIN}}}
	svc := installBillingAuthorizationService(t, store, &billingAuthorizationClient{})
	svc.SetJWTMinter(&fixedAccessMinter{identity: recentBillingIdentity()})
	data, err := os.ReadFile("testdata/github_branch.json")
	require.NoError(t, err)
	stub := &branchStub{t: t}
	require.NoError(t, json.Unmarshal(data, &stub.fixture))
	handler := NewBranchHandler(svc, stub)
	call := func(path string, body []byte, signed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		r.Header.Set("X-User-ID", "forged")
		if signed {
			r.Header.Set("Authorization", "Bearer session")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	require.Equal(t, 401, call(BranchRequestPath, stub.fixture["request"], false).Code)
	require.Equal(t, 400, call(BranchPublishPath, []byte(`{"decider":"forged"}`), true).Code)
	require.Equal(t, 400, call(BranchPublishPath, []byte(`{}{}`), true).Code)
	require.Zero(t, stub.calls)
	require.JSONEq(t, string(stub.fixture["requested"]), call(BranchRequestPath, stub.fixture["request"], true).Body.String())
	require.JSONEq(t, string(stub.fixture["published"]), call(BranchPublishPath, stub.fixture["publish"], true).Body.String())
	require.Equal(t, 2, stub.calls)
}
