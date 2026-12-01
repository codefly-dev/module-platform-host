package adapters

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"accounts/pkg/auth"
)

// authenticateHTTPRequest, the transport behind billing and the subscription
// stream, applies the same rule as Connect and gRPC: the caller is who the
// presented bearer proves. A forwarder's identity headers are not read, with
// one gateway credential, with two, or with a field named twice.
func TestBillingHTTPReadsNoForwardedIdentity(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()
	other := uuid.Must(uuid.NewV7()).String()
	admit := credentialTransports()["billing http"]
	asserted := func() http.Header {
		return http.Header{
			"X-Codefly-Gateway-Token": {"test-gateway-token"},
			"X-Credential-Kind":       {credentialKindSession},
			"X-Scopes":                {""},
			"X-User-Id":               {user},
			"X-Org-Id":                {org},
		}
	}

	t.Run("one credential and one value per field is not a login", func(t *testing.T) {
		_, userID, orgID, err := authenticateHTTPRequest(testCredentialService(), &http.Request{Header: asserted()})
		require.Error(t, err)
		require.Empty(t, userID)
		require.Empty(t, orgID)
	})

	t.Run("two gateway credentials are not a login", func(t *testing.T) {
		headers := asserted()
		headers["X-Codefly-Gateway-Token"] = []string{"test-gateway-token", "caller-chosen"}
		_, err := admit(t, headers)
		require.Error(t, err)
	})

	signedIn := &auth.Identity{UserID: uuid.Must(uuid.NewV7()), OrgID: uuid.Must(uuid.NewV7()), SessionID: uuid.Must(uuid.NewV7())}
	for _, name := range append([]string{publicOriginHeader}, forwardedIdentityHeaders...) {
		t.Run("beside a bearer, "+name+" chooses nothing", func(t *testing.T) {
			headers := asserted()
			headers[http.CanonicalHeaderKey(name)] = []string{other, user}
			headers.Set("Authorization", "Bearer "+sessionBearer(signedIn))
			_, userID, orgID, err := authenticateHTTPRequest(testCredentialService(), &http.Request{Header: headers})
			require.NoError(t, err)
			require.Equal(t, signedIn.UserID.String(), userID)
			require.Equal(t, signedIn.OrgID.String(), orgID)
		})
	}
}
