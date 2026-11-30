package adapters

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// The credentials a test presents. A request is a signed-in caller only through
// a bearer the service verifies, so a test that needs one presents one: a
// session bearer the test verifier resolves to the identity its access token
// would carry, or an API key the test key store resolves to its owner and
// scopes. Neither is a header the service believes.

var presentedTestCredentials sync.Map // bearer -> *auth.Identity | *gen.ValidateAPIKeyResponse

// sessionBearer returns an access token testAccessMinter verifies to identity.
func sessionBearer(identity *auth.Identity) string {
	token := "test-session-" + uuid.NewString()
	presentedTestCredentials.Store(token, identity)
	return token
}

// apiKeyBearer returns an API key that resolves, for the length of the test, to
// user in org carrying scopes. It installs the test key store in place of the
// real one.
func apiKeyBearer(t *testing.T, user, org string, scopes ...string) string {
	t.Helper()
	key := apiKeyPrefix + "test_" + uuid.NewString()
	presentedTestCredentials.Store(key, &gen.ValidateAPIKeyResponse{
		Valid: true, UserId: user, OrganizationId: org, Scopes: scopes, PrincipalKind: "human",
	})
	previous := validatePresentedAPIKey
	validatePresentedAPIKey = func(_ context.Context, presented string) (*gen.ValidateAPIKeyResponse, error) {
		if resolved, ok := presentedTestCredentials.Load(presented); ok {
			if response, ok := resolved.(*gen.ValidateAPIKeyResponse); ok {
				return response, nil
			}
		}
		return &gen.ValidateAPIKeyResponse{Valid: false}, nil
	}
	t.Cleanup(func() { validatePresentedAPIKey = previous })
	return key
}

// testAccessMinter verifies the bearers sessionBearer returned and no other.
type testAccessMinter struct{ fixedAccessMinter }

func (*testAccessMinter) VerifyAccess(token string) (*auth.Identity, error) {
	if resolved, ok := presentedTestCredentials.Load(token); ok {
		if identity, ok := resolved.(*auth.Identity); ok {
			return identity, nil
		}
	}
	return nil, auth.ErrTokenSignature
}

// testMinter is the getMinter of an interceptor under test.
func testMinter() auth.JWTMinter { return &testAccessMinter{} }

// testCredentialService is the service a plain-HTTP route authenticates with.
func testCredentialService() *business.Service {
	svc := &business.Service{}
	svc.SetJWTMinter(testMinter())
	return svc
}

// bearing is the header set of a request presenting bearer.
func bearing(bearer string) http.Header {
	return http.Header{"Authorization": {"Bearer " + bearer}}
}
