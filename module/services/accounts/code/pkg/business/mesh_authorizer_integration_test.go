//go:build !pure

package business_test

import (
	"net/http"
	"testing"

	"accounts/pkg/adapters"

	carrier "github.com/codefly-dev/sdk-go/workcontext"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// Exercise the Envoy wire contract in the normal database suite. Only the
// separate waypoint test proves that the proxy applies the response.
func TestMeshAuthorizerAdmission(t *testing.T) {
	alias, org, token, listOnly, revoke := meshReader(t)
	const host = "reports.example.test"
	const decisionHeader = "x-accounts-decision-id"
	authorizer := &adapters.MeshAuthorizer{Accounts: testService, Host: host, Audience: alias, Methods: []string{meshRead}}
	request := func() *authv3.CheckRequest {
		return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
				Host: host, Method: http.MethodPost, Path: meshRead,
				Headers: map[string]string{"authorization": "Bearer " + token, decisionHeader: "caller-supplied"},
			}},
		}}
	}
	deny := func(t *testing.T, req *authv3.CheckRequest) *authv3.CheckResponse {
		t.Helper()
		out, err := authorizer.Check(testCtx, req)
		require.NoError(t, err)
		require.Equal(t, int32(codes.PermissionDenied), out.GetStatus().GetCode())
		require.Equal(t, typev3.StatusCode_Forbidden, out.GetDeniedResponse().GetStatus().GetCode())
		require.Nil(t, out.GetOkResponse())
		return out
	}
	deny(t, &authv3.CheckRequest{})
	for name, change := range map[string]func(*authv3.AttributeContext_HttpRequest){
		"two carriers":         func(r *authv3.AttributeContext_HttpRequest) { r.Headers[carrier.HeaderName] = token },
		"other service":        func(r *authv3.AttributeContext_HttpRequest) { r.Host = "other.example.test" },
		"other verb":           func(r *authv3.AttributeContext_HttpRequest) { r.Method = http.MethodGet },
		"list without read":    func(r *authv3.AttributeContext_HttpRequest) { r.Headers["authorization"] = "Bearer " + listOnly },
		"other RPC":            func(r *authv3.AttributeContext_HttpRequest) { r.Path = "/demo.Reports/Write" },
		"absent credential":    func(r *authv3.AttributeContext_HttpRequest) { delete(r.Headers, "authorization") },
		"ambiguous credential": func(r *authv3.AttributeContext_HttpRequest) { r.Headers["authorization"] += ", Bearer other" },
	} {
		t.Run(name, func(t *testing.T) {
			req := request()
			change(req.Attributes.Request.Http)
			deny(t, req)
		})
	}
	req := request()
	out, err := authorizer.Check(testCtx, req)
	require.NoError(t, err)
	require.Equal(t, int32(codes.OK), out.GetStatus().GetCode())
	require.NotNil(t, out.GetOkResponse())
	require.ElementsMatch(t, []string{"authorization", carrier.HeaderName}, out.GetOkResponse().GetHeadersToRemove())
	headers := out.GetOkResponse().GetHeaders()
	require.Len(t, headers, 1)
	require.Equal(t, decisionHeader, headers[0].GetHeader().GetKey())
	require.Equal(t, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD, headers[0].GetAppendAction())
	id := out.GetDynamicMetadata().GetFields()["decision_id"].GetStringValue()
	require.NotEmpty(t, id)
	require.NotEqual(t, "caller-supplied", id)
	require.Equal(t, id, headers[0].GetHeader().GetValue())
	require.Equal(t, "admitted", meshRecords(t, org, alias)[id])
	revoke()
	denied := deny(t, req)
	refusalID := denied.GetDynamicMetadata().GetFields()["decision_id"].GetStringValue()
	require.NotEqual(t, id, refusalID)
	require.Equal(t, "refused", meshRecords(t, "", alias)[refusalID])
}
