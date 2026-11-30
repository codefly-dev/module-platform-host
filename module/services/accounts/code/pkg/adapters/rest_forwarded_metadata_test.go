package adapters

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
)

// grpc-gateway's default matcher forwards an inbound Grpc-Metadata-<name>
// header as gRPC metadata <name>. On the REST hop that would let a caller name
// x-user-id, x-org-id or any other identity field beside the one the gateway
// stamped — on a request that genuinely carries the gateway credential — and the
// interceptor would read whichever value came first. The REST matcher declines
// every prefixed spelling, whatever its case: identity and trust fields cross
// the hop only under their own names.
func TestRESTMatcherDeclinesGRPCMetadataPrefixedHeaders(t *testing.T) {
	names := append([]string{
		"Authorization", "X-Codefly-Gateway-Token", publicOriginHeader,
		"X-Codefly-Internal-Token", "X-Codefly-Work-Context", "X-Tenant-Hint",
	}, forwardedIdentityHeaders...)
	for _, name := range names {
		for _, spelling := range []string{
			"Grpc-Metadata-" + name,
			strings.ToLower("Grpc-Metadata-" + name),
			strings.ToUpper("Grpc-Metadata-" + name),
		} {
			key, ok := restIdentityHeaderMatcher(spelling)
			require.Falsef(t, ok, "%s must not become gRPC metadata, got %q", spelling, key)
		}
	}
}

// The same hole end to end: a request as the gateway forwards it (its
// credential, the public origin, the installation it admitted, the caller's
// bearer, and the identity headers it stamps for other upstreams) plus a
// caller's Grpc-Metadata- spelling of every one of those names, transcoded by a
// mux built the way rest_gen.go builds it, then admitted by the Connect
// interceptor it lands on. No identity header crosses the hop at all, what the
// gateway vouches for crosses once under its own name, and the caller accounts
// sees is the one the bearer names.
func TestRESTHopIdentityCannotBeForgedThroughGRPCMetadataPrefix(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	signedIn := &auth.Identity{UserID: uuid.Must(uuid.NewV7()), OrgID: uuid.Must(uuid.NewV7()), SessionID: uuid.Must(uuid.NewV7())}
	bearer := sessionBearer(signedIn)
	stampedInstallation := uuid.Must(uuid.NewV7()).String()
	forged := uuid.Must(uuid.NewV7()).String()

	mux := runtime.NewServeMux(
		runtime.WithMetadata(CustomHeaderToGRPCMetadataAnnotator),
		runtime.WithIncomingHeaderMatcher(restIdentityHeaderMatcher),
	)
	req := httptest.NewRequest(http.MethodGet, "/v1/users/self", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("X-Codefly-Gateway-Token", "test-gateway-token")
	req.Header.Set(publicOriginHeader, "https://app.example.com")
	req.Header.Set(installationHeader, stampedInstallation)
	req.Header.Set("X-User-Id", forged)
	req.Header.Set("X-Org-Id", forged)
	req.Header.Set("X-Session-Id", forged)
	req.Header.Set("X-Credential-Kind", credentialKindAPIKey)
	req.Header.Set("X-Scopes", "*:*")
	for _, name := range append([]string{publicOriginHeader, "Authorization"}, forwardedIdentityHeaders...) {
		req.Header.Set("Grpc-Metadata-"+name, forged)
	}

	ctx, err := runtime.AnnotateContext(context.Background(), mux, req, "/saas.accounts.v1.UserService/GetSelf")
	require.NoError(t, err)
	md, _ := metadata.FromOutgoingContext(ctx)

	require.Equal(t, []string{"test-gateway-token"}, md.Get("x-codefly-gateway-token"))
	require.Equal(t, []string{"https://app.example.com"}, md.Get("x-codefly-public-origin"))
	require.NotEmpty(t, md.Get("authorization"))
	for _, presented := range md.Get("authorization") {
		require.Equal(t, "Bearer "+bearer, presented, "only the bearer the caller presented crosses")
	}
	for _, name := range forwardedIdentityHeaders {
		key := strings.ToLower(name)
		if name == installationHeader {
			require.Equal(t, []string{stampedInstallation}, md.Get(key), "the admitted installation crosses once, as stamped")
			continue
		}
		require.Emptyf(t, md.Get(key), "%s is identity a forwarder wrote, so it does not cross", key)
	}

	// Metadata reaches the Connect handler as request headers.
	headers := http.Header{}
	for key, values := range md {
		for _, value := range values {
			headers.Add(key, value)
		}
	}
	admitted, err := (&connectPolicyInterceptor{getMinter: testMinter}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers)
	require.NoError(t, err)
	identity, ok := auth.VerifiedRequestIdentity(admitted)
	require.True(t, ok)
	require.Equal(t, signedIn.UserID.String(), identity.RealActorID())
	require.Equal(t, signedIn.UserID.String(), identity.EffectiveSubjectID(), "the token names no impersonation")
	require.Equal(t, signedIn.OrgID, identity.OrgID)
	require.Equal(t, credentialKindSession, credentialKindFromContext(admitted))
	require.Empty(t, scopesFromContext(admitted))
	installation, ok := auth.VerifiedInstallation(admitted)
	require.True(t, ok)
	require.Equal(t, stampedInstallation, installation)
}

// The gateway writes exactly one value per field. A second value got there by
// some other path, and a request the gateway credential arrived with is refused
// on Connect and gRPC rather than resolved, though none of the identity fields
// is read any more: the installation and the origin still are.
func TestTrustedForwardedIdentityWithTwoValuesIsRefused(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()
	other := uuid.Must(uuid.NewV7()).String()

	for _, name := range append([]string{publicOriginHeader}, forwardedIdentityHeaders...) {
		t.Run(name, func(t *testing.T) {
			headers := http.Header{
				"X-Codefly-Gateway-Token": {"test-gateway-token"},
				"X-Credential-Kind":       {credentialKindSession},
				"X-Scopes":                {""},
				"X-User-Id":               {user},
				"X-Org-Id":                {org},
			}
			headers[http.CanonicalHeaderKey(name)] = []string{other, user}
			_, err := (&connectPolicyInterceptor{}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers)
			require.Error(t, err)
			require.Contains(t, err.Error(), "ambiguous")

			md := metadata.Pairs("x-codefly-gateway-token", "test-gateway-token", "x-credential-kind", credentialKindSession,
				"x-scopes", "", "x-user-id", user, "x-org-id", org)
			key := strings.ToLower(name)
			md.Set(key, other, user)
			_, err = (&grpcPolicyAuthorizer{exposure: rpcExposureTenant}).authorize(
				metadata.NewIncomingContext(context.Background(), md), "/saas.accounts.v1.UserService/GetSelf")
			require.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}

// Two gateway credentials are not one: nothing beside them is believed, and the
// caller must authenticate for itself, as it must with one.
func TestTwoGatewayCredentialsAreNotTrusted(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()

	_, err := (&connectPolicyInterceptor{}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", http.Header{
		"X-Codefly-Gateway-Token": {"test-gateway-token", "caller-chosen"},
		"X-User-Id":               {user},
		"X-Org-Id":                {org},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "authentication required")

	_, err = (&grpcPolicyAuthorizer{exposure: rpcExposureTenant}).authorize(
		metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-codefly-gateway-token", "test-gateway-token",
			"x-credential-kind", credentialKindSession,
			"x-scopes", "",
			"x-codefly-gateway-token", "caller-chosen",
			"x-user-id", user,
			"x-org-id", org,
		)), "/saas.accounts.v1.UserService/GetSelf")
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}
