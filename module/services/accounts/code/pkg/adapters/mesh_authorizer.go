package adapters

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"accounts/pkg/business"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

// MeshAuthorizer is an Envoy ext_authz provider for one protected service.
// Only the trusted listener config binds the destination to its Authority
// audience. It must be reachable exclusively by its mesh enforcer.
type MeshAuthorizer struct {
	authv3.UnimplementedAuthorizationServer
	Accounts *business.Service
	Host     string
	Audience string
	Methods  []string
}

// Check admits only explicitly configured RPCs. The caller cannot select an alternative
// audience or method through headers. No bearer reaches the untrusted handler.
func (m *MeshAuthorizer) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	r := req.GetAttributes().GetRequest().GetHttp()
	denied := &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden}}
	no := &authv3.CheckResponse{Status: &status.Status{Code: int32(codes.PermissionDenied)}, HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: denied}}
	if m.Accounts == nil || m.Host == "" || m.Audience == "" || !strings.HasPrefix(r.GetPath(), "/") ||
		r.GetHost() != m.Host || r.GetMethod() != http.MethodPost || !slices.Contains(m.Methods, r.GetPath()) {
		return no, nil
	}
	// A caller cannot smuggle a second capability to the destination.
	token, ok := r.GetHeaders()[workContextHeader]
	if bearer, present := r.GetHeaders()["authorization"]; present {
		if ok {
			token, ok = "", false
		} else {
			token, ok = strings.CutPrefix(bearer, "Bearer ")
		}
	}
	if !ok || strings.ContainsAny(token, " ,\r\n\t") {
		token = ""
	}
	id, allow, err := m.Accounts.CheckMeshMethod(ctx, token, m.Audience, r.GetPath())
	if err != nil {
		return no, nil
	}
	// Only the authorizer can supply the correlation ID to access logs.
	meta := &structpb.Struct{Fields: map[string]*structpb.Value{"decision_id": structpb.NewStringValue(id)}}
	if !allow {
		no.DynamicMetadata = meta
		return no, nil
	}
	headers := []*corev3.HeaderValueOption{{Header: &corev3.HeaderValue{Key: "x-accounts-decision-id", Value: id},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}}
	return &authv3.CheckResponse{DynamicMetadata: meta, Status: &status.Status{Code: int32(codes.OK)}, HttpResponse: &authv3.CheckResponse_OkResponse{
		OkResponse: &authv3.OkHttpResponse{Headers: headers, HeadersToRemove: []string{"authorization", workContextHeader}},
	}}, nil
}
