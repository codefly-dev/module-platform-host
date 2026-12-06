package main

import (
	"context"
	"strings"
	"testing"
	"time"

	agenttesting "github.com/codefly-dev/core/agents/testing"

	apigen "auth-gateway/external/host/accounts"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// validAPIKeyClient admits every key, standing in for accounts' ValidateAPIKey.
type validAPIKeyClient struct {
	apigen.APIKeyServiceClient
}

func (validAPIKeyClient) ValidateAPIKey(context.Context, *apigen.ValidateAPIKeyRequest, ...grpc.CallOption) (*apigen.ValidateAPIKeyResponse, error) {
	return &apigen.ValidateAPIKeyResponse{Valid: true, UserId: "user-1", OrganizationId: "org-1"}, nil
}

// The gRPC ext_authz listener answers anyone who can reach its port. The
// gateway credential is what makes accounts believe forwarded identity headers,
// so a Check answer that carried it would hand any holder of an ordinary login
// or API key the means to tell accounts it is any user. The HTTP gateway stamps
// the credential itself, only on accounts routes; a Check answer never carries
// it, over the wire or in process.
func TestExtAuthzListener_NeverReturnsTheGatewayCredential(t *testing.T) {
	s, priv := newTestExtAuthz(t)
	s.apiKey = validAPIKeyClient{}

	conn := agenttesting.GRPCConnection(t, func(server grpc.ServiceRegistrar) {
		authv3.RegisterAuthorizationServer(server, s)
	})
	client := authv3.NewAuthorizationClient(conn)

	for name, bearer := range map[string]string{
		"session token": signClaims(t, priv, validClaims(time.Now())),
		"api key":       "cfly_sk_example",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			resp, err := client.Check(ctx, checkReq("/v1/users", map[string]string{
				"authorization": "Bearer " + bearer,
			}))
			require.NoError(t, err)
			ok := resp.GetOkResponse()
			require.NotNil(t, ok, "a valid credential is admitted")
			require.NotEmpty(t, headerMap(resp)["x-user-id"], "identity is still projected")

			for _, h := range ok.GetHeaders() {
				require.NotEqual(t, "x-codefly-gateway-token", strings.ToLower(h.GetHeader().GetKey()))
				require.NotContains(t, h.GetHeader().GetValue(), "test-gateway-token",
					"header %q carries the gateway credential", h.GetHeader().GetKey())
			}
			require.Contains(t, ok.GetHeadersToRemove(), "x-codefly-gateway-token",
				"a caller-supplied gateway credential is removed, never forwarded")
		})
	}
}
