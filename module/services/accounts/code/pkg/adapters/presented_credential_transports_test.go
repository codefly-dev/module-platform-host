package adapters

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// credentialTransport admits one request on one of the transports that
// establish a signed-in caller, and returns the admitted context.
type credentialTransport func(t *testing.T, headers http.Header) (context.Context, error)

func credentialTransports() map[string]credentialTransport {
	return map[string]credentialTransport{
		"connect": func(t *testing.T, headers http.Header) (context.Context, error) {
			return (&connectPolicyInterceptor{getMinter: testMinter}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers.Clone())
		},
		// REST is transcoded by a mux built the way rest_gen.go builds it, and
		// the metadata reaches the Connect handler as request headers.
		"rest": func(t *testing.T, headers http.Header) (context.Context, error) {
			mux := runtime.NewServeMux(
				runtime.WithMetadata(CustomHeaderToGRPCMetadataAnnotator),
				runtime.WithIncomingHeaderMatcher(restIdentityHeaderMatcher),
			)
			req := httptest.NewRequest(http.MethodGet, "/v1/users/self", nil)
			req.Header = headers.Clone()
			ctx, err := runtime.AnnotateContext(context.Background(), mux, req, "/saas.accounts.v1.UserService/GetSelf")
			require.NoError(t, err)
			md, _ := metadata.FromOutgoingContext(ctx)
			forwarded := http.Header{}
			for key, values := range md {
				for _, value := range values {
					forwarded.Add(key, value)
				}
			}
			return (&connectPolicyInterceptor{getMinter: testMinter}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", forwarded)
		},
		"grpc": func(t *testing.T, headers http.Header) (context.Context, error) {
			md := metadata.MD{}
			for key, values := range headers {
				md.Append(strings.ToLower(key), values...)
			}
			return (&grpcPolicyAuthorizer{getMinter: testMinter, exposure: rpcExposureTenant}).authorize(
				metadata.NewIncomingContext(context.Background(), md), "/saas.accounts.v1.UserService/GetSelf")
		},
		"billing http": func(t *testing.T, headers http.Header) (context.Context, error) {
			req := httptest.NewRequest(http.MethodGet, "/v1/billing/subscription", nil)
			req.Header = headers.Clone()
			ctx, _, _, err := authenticateHTTPRequest(testCredentialService(), req)
			return ctx, err
		},
	}
}

// The retired assertion: who an API key or a session acts as, written beside
// the request by a forwarder and vouched for by the gateway credential. No
// transport reads it. Complete or partial, it is not a credential, and a
// request presenting nothing else is unauthenticated.
func TestAForwardedCredentialAssertionIsRefusedOnEveryTransport(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()
	base := func() http.Header {
		return http.Header{
			"X-Codefly-Gateway-Token": {"test-gateway-token"},
			"X-User-Id":               {user},
			"X-Org-Id":                {org},
		}
	}
	cases := map[string]http.Header{}
	cases["an API key with its scopes"] = base()
	cases["an API key with its scopes"].Set("X-Credential-Kind", credentialKindAPIKey)
	cases["an API key with its scopes"]["X-Scopes"] = []string{"users:read"}
	cases["an API key without X-Scopes"] = base()
	cases["an API key without X-Scopes"].Set("X-Credential-Kind", credentialKindAPIKey)
	cases["a session"] = base()
	cases["a session"].Set("X-Credential-Kind", credentialKindSession)
	cases["a session"]["X-Scopes"] = []string{""}
	cases["no credential kind"] = base()
	cases["no credential kind"]["X-Scopes"] = []string{"users:read"}
	cases["neither header"] = base()
	cases["an unknown credential kind"] = base()
	cases["an unknown credential kind"].Set("X-Credential-Kind", "service_account")
	cases["an unknown credential kind"]["X-Scopes"] = []string{""}

	for transport, admit := range credentialTransports() {
		for name, headers := range cases {
			t.Run(transport+"/"+name, func(t *testing.T) {
				ctx, err := admit(t, headers)
				require.Error(t, err, "an assertion is not a credential")
				if transport == "grpc" {
					require.Equal(t, codes.Unauthenticated, status.Code(err))
				}
				_, signedIn := auth.VerifiedRequestIdentity(ctx)
				require.False(t, signedIn)
				require.Empty(t, credentialKindFromContext(ctx))
				require.Empty(t, scopesFromContext(ctx))
			})
		}
	}
}

// What a request presented is what it is held to: a scoped key keeps the
// ceiling its own record carries, a key created without scopes arrives with
// none — and so, at the scope gate, with no authority — and an access token is
// a session. A forwarder's headers beside the credential change none of it.
func TestAPresentedCredentialIsHeldToWhatItCarries(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	user := uuid.Must(uuid.NewV7())
	org := uuid.Must(uuid.NewV7())
	// What a forwarder holding the gateway credential would say instead.
	forged := func(headers http.Header) http.Header {
		headers.Set("X-Codefly-Gateway-Token", "test-gateway-token")
		headers.Set("X-User-Id", uuid.Must(uuid.NewV7()).String())
		headers.Set("X-Org-Id", uuid.Must(uuid.NewV7()).String())
		headers.Set("X-Credential-Kind", credentialKindSession)
		headers.Set("X-Scopes", "*:*")
		return headers
	}

	for name, admit := range credentialTransports() {
		// The plain-HTTP routes declare no scope, so the key is verified and
		// the route then declines the key.
		keyRefused := name == "billing http"
		t.Run(name+"/scoped", func(t *testing.T) {
			ctx, err := admit(t, forged(bearing(apiKeyBearer(t, user.String(), org.String(), "users:read"))))
			if keyRefused {
				require.ErrorIs(t, err, errAPIKeyNotAccepted)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"users:read"}, scopesFromContext(ctx))
			require.Equal(t, credentialKindAPIKey, credentialKindFromContext(ctx))
			identity, ok := auth.VerifiedRequestIdentity(ctx)
			require.True(t, ok)
			require.Equal(t, user, identity.EffectiveSubject)
			require.Equal(t, org, identity.OrgID)
		})
		t.Run(name+"/created without scopes", func(t *testing.T) {
			ctx, err := admit(t, forged(bearing(apiKeyBearer(t, user.String(), org.String()))))
			if keyRefused {
				require.ErrorIs(t, err, errAPIKeyNotAccepted)
				return
			}
			require.NoError(t, err)
			require.Empty(t, scopesFromContext(ctx))
			require.Equal(t, credentialKindAPIKey, credentialKindFromContext(ctx))
		})
		t.Run(name+"/a key the store does not hold", func(t *testing.T) {
			apiKeyBearer(t, user.String(), org.String(), "users:read")
			_, err := admit(t, forged(bearing(apiKeyPrefix+"test_unknown")))
			require.Error(t, err)
			require.NotErrorIs(t, err, errAPIKeyNotAccepted)
			if name == "grpc" {
				require.Equal(t, codes.Unauthenticated, status.Code(err))
			}
		})
		t.Run(name+"/session", func(t *testing.T) {
			ctx, err := admit(t, forged(bearing(sessionBearer(&auth.Identity{UserID: user, OrgID: org, SessionID: uuid.Must(uuid.NewV7())}))))
			require.NoError(t, err)
			require.Equal(t, credentialKindSession, credentialKindFromContext(ctx))
			require.Empty(t, scopesFromContext(ctx))
			identity, ok := auth.VerifiedRequestIdentity(ctx)
			require.True(t, ok)
			require.Equal(t, user, identity.EffectiveSubject)
		})
	}
}

// A key store that cannot answer is an outage, not a bad key: the caller is
// told to retry and is never admitted on the unanswered question.
func TestAnUnreachableKeyStoreFailsClosed(t *testing.T) {
	previous := validatePresentedAPIKey
	validatePresentedAPIKey = func(context.Context, string) (*gen.ValidateAPIKeyResponse, error) {
		return nil, context.DeadlineExceeded
	}
	t.Cleanup(func() { validatePresentedAPIKey = previous })

	ctx, err := authenticatePresentedCredential(context.Background(), testMinter(), apiKeyPrefix+"test_any", "/saas.accounts.v1.UserService/GetSelf", "test")
	require.Equal(t, codes.Unavailable, status.Code(err))
	_, signedIn := auth.VerifiedRequestIdentity(ctx)
	require.False(t, signedIn)
}

// The assurance evidence a request is held to (how the person authenticated,
// when, and when they last passed a second factor) is the verified token's own
// claims on every transport, so a step-up gate reads the same thing whichever
// way the request arrived. A forwarder's assurance headers are not read.
func TestVerifiedTokenCarriesItsAssuranceOnEveryTransport(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	now := time.Now().Truncate(time.Second)
	bearer := sessionBearer(&auth.Identity{
		UserID:                uuid.Must(uuid.NewV7()),
		OrgID:                 uuid.Must(uuid.NewV7()),
		SessionID:             uuid.Must(uuid.NewV7()),
		AuthenticationMethods: []string{auth.AuthenticationMethodOAuth},
		AuthenticatedAt:       now.Add(-2 * time.Hour),
		AssuranceLevel:        auth.AssuranceLevelAAL1,
	})
	steppedUp := sessionBearer(&auth.Identity{
		UserID:                uuid.Must(uuid.NewV7()),
		OrgID:                 uuid.Must(uuid.NewV7()),
		SessionID:             uuid.Must(uuid.NewV7()),
		AuthenticationMethods: []string{auth.AuthenticationMethodOAuth, auth.AuthenticationMethodOTP},
		AuthenticatedAt:       now.Add(-2 * time.Minute),
		AssuranceLevel:        auth.AssuranceLevelAAL2,
		MFAVerifiedAt:         now.Add(-time.Minute),
	})

	for name, admit := range credentialTransports() {
		t.Run(name, func(t *testing.T) {
			// A forwarder claiming a fresh second factor for a token that has none.
			headers := bearing(bearer)
			headers.Set("X-Codefly-Gateway-Token", "test-gateway-token")
			headers.Set("X-Credential-Kind", credentialKindSession)
			headers.Set("X-Scopes", "")
			headers.Set("X-Authentication-Methods", "oauth,otp")
			headers.Set("X-Auth-Time", strconv.FormatInt(now.Unix(), 10))
			headers.Set("X-Assurance-Level", auth.AssuranceLevelAAL2)
			headers.Set("X-MFA-Verified-At", strconv.FormatInt(now.Unix(), 10))
			headers.Set("X-MFA-Satisfied", "true")
			ctx, err := admit(t, headers)
			require.NoError(t, err)
			got := auth.AssuranceFromContext(ctx)
			require.Equal(t, auth.AssuranceLevelAAL1, got.Level)
			require.Equal(t, []string{auth.AuthenticationMethodOAuth}, got.AuthenticationMethods)
			require.True(t, got.MFAVerifiedAt.IsZero())
			require.False(t, got.HasRecentMFA(now, auth.DefaultRecentStepUpMaxAge), "a header must not stand in for a second factor")

			ctx, err = admit(t, bearing(steppedUp))
			require.NoError(t, err)
			got = auth.AssuranceFromContext(ctx)
			require.Equal(t, []string{auth.AuthenticationMethodOAuth, auth.AuthenticationMethodOTP}, got.AuthenticationMethods)
			require.Equal(t, now.Add(-2*time.Minute), got.AuthenticatedAt)
			require.Equal(t, auth.AssuranceLevelAAL2, got.Level)
			require.Equal(t, now.Add(-time.Minute), got.MFAVerifiedAt)
			require.True(t, got.HasRecentMFA(now, auth.DefaultRecentStepUpMaxAge))
		})
	}
}
