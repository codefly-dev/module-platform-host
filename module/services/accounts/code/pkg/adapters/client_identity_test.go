package adapters

import (
	"context"
	"net/http"
	"testing"

	"accounts/pkg/auth"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

const forwardedClientID = "example-console"

// The registered client a session came through is the access token's `azp`.
// Every transport projects it onto the same typed identity, so an audited call
// can name the client it was made through whichever way it arrived.
func TestTokenClientIsProjectedAcrossTransports(t *testing.T) {
	bearer := sessionBearer(&auth.Identity{
		UserID:    uuid.MustParse(supportActorID),
		OrgID:     uuid.MustParse(targetOrgID),
		SessionID: uuid.Must(uuid.NewV7()),
		ClientID:  forwardedClientID,
	})

	connectCtx, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(
		context.Background(), "/saas.accounts.v1.UserService/GetSelf", bearing(bearer))
	require.NoError(t, err)

	grpcCtx, err := (&grpcPolicyAuthorizer{getMinter: testMinter, exposure: rpcExposureTenant}).authorize(
		metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+bearer)),
		"/saas.accounts.v1.UserService/GetSelf")
	require.NoError(t, err)

	httpCtx, _, _, err := authenticateHTTPRequest(testCredentialService(), &http.Request{Header: bearing(bearer)})
	require.NoError(t, err)

	for name, ctx := range map[string]context.Context{
		"Connect":    connectCtx,
		"gRPC":       grpcCtx,
		"plain HTTP": httpCtx,
	} {
		identity, ok := auth.VerifiedRequestIdentity(ctx)
		require.True(t, ok, name)
		require.Equal(t, forwardedClientID, identity.ClientID, name)
		require.Equal(t, supportActorID, identity.RealActorID(), name)
	}
}

// The host's own web session names no client, so the field stays empty rather
// than acquiring a placeholder that audit would have to interpret.
func TestSessionWithoutAClientProjectsNone(t *testing.T) {
	ctx, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(
		context.Background(), "/saas.accounts.v1.UserService/GetSelf", bearing(sessionBearer(&auth.Identity{
			UserID:    uuid.MustParse(supportActorID),
			OrgID:     uuid.MustParse(targetOrgID),
			SessionID: uuid.Must(uuid.NewV7()),
		})))
	require.NoError(t, err)

	identity, ok := auth.VerifiedRequestIdentity(ctx)
	require.True(t, ok)
	require.Empty(t, identity.ClientID)
}

// A client header is never recorded, whoever wrote it: the caller's own, or a
// forwarder's under the gateway credential, well-formed or not. A caller cannot
// attribute their call to a client they are not using, and a call made through
// a client is never recorded as someone else's: only the token names it.
func TestForgedClientHeaderIsNotTrusted(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	for name, test := range map[string]struct {
		gatewayCredential bool
		header            string
		tokenClient       string
	}{
		"a caller's own":                         {false, forwardedClientID, ""},
		"under the gateway credential":           {true, forwardedClientID, ""},
		"unregistrable, under the credential":    {true, "Not A Client Id", ""},
		"beside a token that names another":      {true, forwardedClientID, "example-desktop"},
		"unregistrable, beside a token's client": {true, "Not A Client Id", "example-desktop"},
	} {
		t.Run(name, func(t *testing.T) {
			bearer := sessionBearer(&auth.Identity{
				UserID:    uuid.MustParse(supportActorID),
				SessionID: uuid.Must(uuid.NewV7()),
				ClientID:  test.tokenClient,
			})
			connectHeaders := http.Header{
				"Authorization":     []string{"Bearer " + bearer},
				"X-User-Id":         []string{supportActorID},
				"X-Client-Id":       []string{test.header},
				"X-Credential-Kind": []string{credentialKindSession},
				"X-Scopes":          []string{""},
			}
			grpcMD := metadata.Pairs(
				"authorization", "Bearer "+bearer,
				"x-user-id", supportActorID,
				"x-client-id", test.header,
				"x-credential-kind", credentialKindSession,
				"x-scopes", "",
			)
			if test.gatewayCredential {
				connectHeaders.Set("X-Codefly-Gateway-Token", "test-gateway-token")
				grpcMD.Set("x-codefly-gateway-token", "test-gateway-token")
			}

			connectCtx, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(
				context.Background(), "/saas.accounts.v1.UserService/GetSelf", connectHeaders)
			require.NoError(t, err)
			identity, ok := auth.VerifiedRequestIdentity(connectCtx)
			require.True(t, ok)
			require.Equal(t, test.tokenClient, identity.ClientID, "a client header must not be recorded")

			grpcCtx, err := (&grpcPolicyAuthorizer{getMinter: testMinter, exposure: rpcExposureTenant}).authorize(
				metadata.NewIncomingContext(context.Background(), grpcMD), "/saas.accounts.v1.UserService/GetSelf")
			require.NoError(t, err)
			identity, ok = auth.VerifiedRequestIdentity(grpcCtx)
			require.True(t, ok)
			require.Equal(t, test.tokenClient, identity.ClientID)
		})
	}
}
