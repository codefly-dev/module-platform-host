package adapters

import (
	"context"
	"net/http"
	"testing"
	"time"

	"accounts/pkg/auth"
	"accounts/pkg/business"

	"connectrpc.com/connect"
	"github.com/codefly-dev/core/wool"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestReflectionRPCsAreDeniedAsUnclassified(t *testing.T) {
	// gRPC server reflection is registered on the tenant server (grpc_gen.go),
	// but its methods are not in the RPC policy catalog, so the default-deny
	// authorizer rejects them before any handler runs — reflection leaks no
	// schema even though it is registered. A regression that classified or
	// exempted reflection would hand unauthenticated callers the full API
	// surface; this pins the deny.
	policy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureTenant}
	for _, method := range []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	} {
		_, err := policy.authorize(context.Background(), method)
		require.Error(t, err, method)
		require.Equal(t, codes.PermissionDenied, status.Code(err), method)
	}
}

func TestDirectJWTStampsVerifiedActorOnContext(t *testing.T) {
	chain := &auth.Actor{Subject: "svc:billing-worker", Act: &auth.Actor{Subject: "svc:gateway"}}
	minter := &fixedAccessMinter{identity: &auth.Identity{
		UserID:    uuid.Must(uuid.NewV7()),
		SessionID: uuid.Must(uuid.NewV7()),
		Actor:     chain,
	}}
	policy := &grpcPolicyAuthorizer{
		getMinter: func() auth.JWTMinter { return minter },
		exposure:  rpcExposureTenant,
	}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer any"))
	ctx, err := policy.authorize(ctx, "/saas.accounts.v1.UserService/GetSelf")
	require.NoError(t, err)

	// The actor chain survives to the handler context instead of being decoded
	// and discarded.
	got, ok := auth.VerifiedActorFromContext(ctx)
	require.True(t, ok)
	require.Equal(t, chain, got)
}

// A forwarded x-act is never a verified actor: the delegation chain is a claim
// of the access token and is read from nowhere else, with or without the
// gateway credential beside the header.
func TestForwardedActIsNeverAVerifiedActor(t *testing.T) {
	previousGateway := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousGateway) })

	plain := &fixedAccessMinter{identity: &auth.Identity{UserID: uuid.Must(uuid.NewV7()), SessionID: uuid.Must(uuid.NewV7())}}
	policy := &grpcPolicyAuthorizer{getMinter: func() auth.JWTMinter { return plain }, exposure: rpcExposureTenant}
	for name, forwarded := range map[string]metadata.MD{
		"under the gateway credential": metadata.Pairs(
			"x-codefly-gateway-token", "test-gateway-token",
			"x-credential-kind", credentialKindSession,
			"x-scopes", "",
			"x-user-id", uuid.Must(uuid.NewV7()).String(),
			"x-act", `{"sub":"svc:billing-worker","act":{"sub":"svc:gateway"}}`,
			"authorization", "Bearer any",
		),
		"without it": metadata.Pairs(
			"x-user-id", uuid.Must(uuid.NewV7()).String(),
			"x-act", `{"sub":"svc:attacker"}`,
			"authorization", "Bearer any",
		),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, err := policy.authorize(metadata.NewIncomingContext(context.Background(), forwarded), "/saas.accounts.v1.UserService/GetSelf")
			require.NoError(t, err)
			_, ok := auth.VerifiedActorFromContext(ctx)
			require.False(t, ok, "a forwarded x-act must not be trusted")
			md, _ := metadata.FromIncomingContext(ctx)
			require.Empty(t, md.Get("x-act"))
		})
	}
}

func TestPolicyAdmissionFailsClosedWhenRevocationUnavailable(t *testing.T) {
	const method = "/saas.accounts.v1.UserService/GetSelf"
	minter := func() auth.JWTMinter {
		return &fixedAccessMinter{verifyErr: auth.ErrRevocationUnavailable}
	}

	// A revocation-store outage is a retryable operator-side failure, not bad
	// credentials: the caller must be denied (fail-closed) with Unavailable so a
	// possibly-revoked token is never admitted.
	connectPolicy := &connectPolicyInterceptor{getMinter: minter}
	_, connectErr := connectPolicy.authorize(context.Background(), method, http.Header{"Authorization": []string{"Bearer any"}})
	require.Equal(t, connect.CodeUnavailable, connect.CodeOf(connectErr))

	grpcPolicy := &grpcPolicyAuthorizer{getMinter: minter, exposure: rpcExposureTenant}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer any"))
	_, grpcErr := grpcPolicy.authorize(ctx, method)
	require.Equal(t, codes.Unavailable, status.Code(grpcErr))
}

func TestPolicyAdmissionParity(t *testing.T) {
	previousToken := internalToken
	SetInternalToken("test-internal-token")
	t.Cleanup(func() { SetInternalToken(previousToken) })

	connectPolicy := &connectPolicyInterceptor{getMinter: nil}
	grpcPolicy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureTenant}

	tests := []struct {
		name        string
		procedure   string
		headers     http.Header
		metadata    metadata.MD
		connectCode connect.Code
		grpcCode    codes.Code
	}{
		{name: "public", procedure: "/saas.accounts.v1.UserService/Version"},
		{name: "protected without identity", procedure: "/saas.accounts.v1.UserService/GetSelf", connectCode: connect.CodeUnauthenticated, grpcCode: codes.Unauthenticated},
		{name: "internal without credential", procedure: "/saas.accounts.v1.APIKeyService/ValidateAPIKey", connectCode: connect.CodePermissionDenied, grpcCode: codes.PermissionDenied},
		{name: "internal with credential remains private", procedure: "/saas.accounts.v1.APIKeyService/ValidateAPIKey", headers: http.Header{"X-Codefly-Internal-Token": []string{"test-internal-token"}}, metadata: metadata.Pairs("x-codefly-internal-token", "test-internal-token"), connectCode: connect.CodePermissionDenied, grpcCode: codes.PermissionDenied},
		{name: "unknown method", procedure: "/saas.accounts.v1.UserService/FutureUnclassifiedRPC", connectCode: connect.CodePermissionDenied, grpcCode: codes.PermissionDenied},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			headers := test.headers
			if headers == nil {
				headers = make(http.Header)
			}
			_, connectErr := connectPolicy.authorize(context.Background(), test.procedure, headers)
			if test.connectCode == 0 {
				require.NoError(t, connectErr)
			} else {
				require.Equal(t, test.connectCode, connect.CodeOf(connectErr))
			}

			ctx := metadata.NewIncomingContext(context.Background(), test.metadata)
			_, grpcErr := grpcPolicy.authorize(ctx, test.procedure)
			if test.grpcCode == codes.OK {
				require.NoError(t, grpcErr)
			} else {
				require.Equal(t, test.grpcCode, status.Code(grpcErr))
			}
		})
	}
}

func TestPolicyAdmissionRejectsSpoofedForwardedIdentity(t *testing.T) {
	connectPolicy := &connectPolicyInterceptor{getMinter: nil}
	headers := http.Header{"X-User-Id": []string{"spoofed"}}
	_, err := connectPolicy.authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	require.Empty(t, headers.Get("X-User-Id"))

	grpcPolicy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureTenant}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"x-user-id", "spoofed",
		string(wool.UserAuthIDKey), "spoofed",
	))
	ctx, err = grpcPolicy.authorize(ctx, "/saas.accounts.v1.UserService/GetSelf")
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	md, _ := metadata.FromIncomingContext(ctx)
	require.Empty(t, md.Get("x-user-id"))
	require.Empty(t, md.Get(string(wool.UserAuthIDKey)))
}

func TestPolicyAdmissionInternalCredentialFailsClosedWhenUnconfigured(t *testing.T) {
	previousToken := internalToken
	SetInternalToken("")
	t.Cleanup(func() { SetInternalToken(previousToken) })

	policy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureInternal}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "anything"))
	_, err := policy.authorize(ctx, "/saas.accounts.v1.PermissionService/CheckPermission")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestInternalListenerOnlyAdmitsInternalRPCWithCredential(t *testing.T) {
	previousToken := internalToken
	SetInternalToken("test-internal-token")
	t.Cleanup(func() { SetInternalToken(previousToken) })

	policy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureInternal}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "test-internal-token"))
	_, err := policy.authorize(ctx, "/saas.accounts.v1.APIKeyService/ValidateAPIKey")
	require.NoError(t, err)

	_, err = policy.authorize(context.Background(), "/saas.accounts.v1.APIKeyService/ValidateAPIKey")
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	_, err = policy.authorize(ctx, "/saas.accounts.v1.UserService/GetSelf")
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

// The module authority endpoint is the internal tier narrowed to what a
// composed module may call, and it denies by default: every procedure on it
// requires the calling module's own Work Context before any handler runs —
// the internal token is never a substitute — except the explicit allowlist of
// workload mints, which prove the module from the request itself. A host-only
// internal method and a tenant method never pass, whatever they carry.
func TestModuleAuthorityListenerAdmitsOnlyTheModuleSurface(t *testing.T) {
	installModuleWorkContextService(t, documentsPrincipals)
	installModuleWorkContextAuthority(t)
	previousToken := internalToken
	SetInternalToken("test-internal-token")
	t.Cleanup(func() { SetInternalToken(previousToken) })

	policy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureModule}
	withToken := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "test-internal-token"))
	asModule := stampModuleWorkContext(t, business.ModulePrincipalID("documents"), moduleWorkContextTenant)

	for _, method := range business.ModuleAuthorityProcedures() {
		_, err := policy.authorize(asModule, method)
		require.NoError(t, err, "%s with the calling module's Work Context", method)
		for name, ctx := range map[string]context.Context{"no credential": context.Background(), "the internal token alone": withToken} {
			_, err = policy.authorize(ctx, method)
			if business.ModuleAuthorityAuthenticatesInRequest(method) {
				require.NoError(t, err, "%s proves the module from its request", method)
				continue
			}
			require.Equal(t, codes.Unauthenticated, status.Code(err), "%s with %s", method, name)
			require.Contains(t, status.Convert(err).Message(), "answers only an authenticated module", method)
		}
	}
	for _, method := range []string{
		"/saas.accounts.v1.ModuleCapabilitiesService/MintModuleWorkContext",
		"/saas.accounts.v1.APIKeyService/ValidateAPIKey",
		"/saas.accounts.v1.PermissionService/CheckPermission",
		"/saas.accounts.v1.UsageService/ConsumeUsage",
		"/saas.accounts.v1.UserService/GetSelf",
		// Internal-tier, and on the same service as the two admitted oracles,
		// but it proves no caller and writes a replay claim for the org the
		// request names.
		"/saas.accounts.v1.WorkContextService/ConsumeSingleUse",
	} {
		for _, ctx := range []context.Context{withToken, asModule} {
			_, err := policy.authorize(ctx, method)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%s must stay off the endpoint whatever it carries", method)
		}
	}
}

func TestInternalListenerAcceptsRotationTokenDuringOverlap(t *testing.T) {
	previousToken := internalToken
	previousRotation := rotationInternalTokens
	SetInternalToken("new-internal-token")
	SetInternalTokenRotation("previous-internal-token", "")
	t.Cleanup(func() {
		SetInternalToken(previousToken)
		rotationInternalTokens = previousRotation
	})

	policy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureInternal}
	const method = "/saas.accounts.v1.APIKeyService/ValidateAPIKey"

	// Both the current and the still-valid previous credential are admitted.
	for _, token := range []string{"new-internal-token", "previous-internal-token"} {
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", token))
		_, err := policy.authorize(ctx, method)
		require.NoError(t, err, "token %q should be accepted during overlap", token)
	}

	// A retired credential is refused.
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "retired-internal-token"))
	_, err := policy.authorize(ctx, method)
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	// Once rotation completes and the previous token is cleared, only the
	// current credential remains valid.
	SetInternalTokenRotation()
	ctx = metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "previous-internal-token"))
	_, err = policy.authorize(ctx, method)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

// The retired sign-in: identity headers vouched for by the gateway credential.
// A request carrying them and no credential of its own is unauthenticated on
// every transport, and beside a real bearer they change nothing: the caller is
// who the token names.
func TestForwardedIdentityIsNotALoginEvenUnderTheGatewayCredential(t *testing.T) {
	previousToken := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousToken) })

	const (
		forwardedUser = "019f6bf7-5b1c-730d-9687-fe6d4aff31ee"
		forwardedOrg  = "019f6bf7-5b4b-74e5-8c17-092259bb1663"
	)
	signedIn := &auth.Identity{UserID: uuid.Must(uuid.NewV7()), OrgID: uuid.Must(uuid.NewV7()), SessionID: uuid.Must(uuid.NewV7())}
	getMinter := func() auth.JWTMinter { return &fixedAccessMinter{identity: signedIn} }
	forwardedHeaders := func() http.Header {
		return http.Header{
			"X-Codefly-Gateway-Token": []string{"test-gateway-token"},
			"X-Credential-Kind":       []string{credentialKindAPIKey},
			"X-Scopes":                []string{"*:*"},
			"X-User-Id":               []string{forwardedUser},
			"X-Org-Id":                []string{forwardedOrg},
		}
	}
	forwardedMetadata := func(extra ...string) metadata.MD {
		return metadata.Pairs(append([]string{
			"x-codefly-gateway-token", "test-gateway-token",
			"x-credential-kind", credentialKindAPIKey,
			"x-scopes", "*:*",
			"x-user-id", forwardedUser,
			"x-org-id", forwardedOrg,
			string(wool.UserIDKey), forwardedUser,
		}, extra...)...)
	}

	t.Run("connect without a bearer is unauthenticated", func(t *testing.T) {
		headers := forwardedHeaders()
		ctx, err := (&connectPolicyInterceptor{getMinter: getMinter}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers)
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		_, ok := auth.VerifiedRequestIdentity(ctx)
		require.False(t, ok)
		require.Empty(t, headers.Get("X-User-Id"))
		require.Empty(t, headers.Get("X-Codefly-Gateway-Token"))
	})
	t.Run("grpc without a bearer is unauthenticated", func(t *testing.T) {
		ctx := metadata.NewIncomingContext(context.Background(), forwardedMetadata())
		ctx, err := (&grpcPolicyAuthorizer{getMinter: getMinter, exposure: rpcExposureTenant}).authorize(ctx, "/saas.accounts.v1.UserService/GetSelf")
		require.Equal(t, codes.Unauthenticated, status.Code(err))
		_, ok := auth.VerifiedRequestIdentity(ctx)
		require.False(t, ok)
		md, _ := metadata.FromIncomingContext(ctx)
		require.Empty(t, md.Get("x-user-id"))
		require.Empty(t, md.Get(string(wool.UserIDKey)))
	})
	t.Run("connect beside a bearer is the token's person", func(t *testing.T) {
		headers := forwardedHeaders()
		headers.Set("Authorization", "Bearer any")
		ctx, err := (&connectPolicyInterceptor{getMinter: getMinter}).authorize(context.Background(), "/saas.accounts.v1.UserService/GetSelf", headers)
		require.NoError(t, err)
		userID, ok := wool.Get(ctx).UserID()
		require.True(t, ok)
		require.Equal(t, signedIn.UserID.String(), userID)
		require.Equal(t, credentialKindSession, credentialKindFromContext(ctx))
		require.Empty(t, scopesFromContext(ctx))
	})
	t.Run("grpc beside a bearer is the token's person", func(t *testing.T) {
		ctx := metadata.NewIncomingContext(context.Background(), forwardedMetadata("authorization", "Bearer any"))
		ctx, err := (&grpcPolicyAuthorizer{getMinter: getMinter, exposure: rpcExposureTenant}).authorize(ctx, "/saas.accounts.v1.UserService/GetSelf")
		require.NoError(t, err)
		userID, ok := wool.Get(ctx).UserID()
		require.True(t, ok)
		require.Equal(t, signedIn.UserID.String(), userID)
		require.Equal(t, credentialKindSession, credentialKindFromContext(ctx))
		require.Empty(t, scopesFromContext(ctx))
	})
	t.Run("the internal listener names nobody from them", func(t *testing.T) {
		previousInternal := internalToken
		SetInternalToken("test-internal-token")
		t.Cleanup(func() { SetInternalToken(previousInternal) })
		ctx := metadata.NewIncomingContext(context.Background(), forwardedMetadata("x-codefly-internal-token", "test-internal-token"))
		ctx, err := (&grpcPolicyAuthorizer{getMinter: getMinter, exposure: rpcExposureInternal}).authorize(ctx, "/saas.accounts.v1.PermissionService/CheckPermission")
		require.NoError(t, err, "the internal credential admits the service")
		_, err = requireAuth(ctx)
		require.Equal(t, codes.Unauthenticated, status.Code(err), "and no user")
	})
}

func TestPublicOriginRequiresGatewayCredential(t *testing.T) {
	previousToken := gatewayToken
	SetGatewayToken("test-gateway-token")
	t.Cleanup(func() { SetGatewayToken(previousToken) })

	connectPolicy := &connectPolicyInterceptor{getMinter: nil}
	headers := http.Header{
		"X-Codefly-Gateway-Token": []string{"test-gateway-token"},
		"X-Credential-Kind":       []string{credentialKindSession},
		"X-Scopes":                []string{""},
		publicOriginHeader:        []string{"http://localhost:54321"},
	}
	ctx, err := connectPolicy.authorize(context.Background(), "/saas.accounts.v1.AuthService/BeginOAuth", headers)
	require.NoError(t, err)
	origin, ok := auth.VerifiedPublicOrigin(ctx)
	require.True(t, ok)
	require.Equal(t, "http://localhost:54321", origin)
	require.Empty(t, headers.Get(publicOriginHeader))

	spoofed := http.Header{publicOriginHeader: []string{"https://evil.example"}}
	ctx, err = connectPolicy.authorize(context.Background(), "/saas.accounts.v1.AuthService/BeginOAuth", spoofed)
	require.NoError(t, err)
	_, ok = auth.VerifiedPublicOrigin(ctx)
	require.False(t, ok)

	grpcPolicy := &grpcPolicyAuthorizer{getMinter: nil, exposure: rpcExposureTenant}
	grpcCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"x-codefly-gateway-token", "test-gateway-token",
		"x-credential-kind", credentialKindSession,
		"x-scopes", "",
		"x-codefly-public-origin", "http://localhost:54321",
	))
	grpcCtx, err = grpcPolicy.authorize(grpcCtx, "/saas.accounts.v1.AuthService/BeginOAuth")
	require.NoError(t, err)
	origin, ok = auth.VerifiedPublicOrigin(grpcCtx)
	require.True(t, ok)
	require.Equal(t, "http://localhost:54321", origin)
	grpcHeaders, ok := metadata.FromIncomingContext(grpcCtx)
	require.True(t, ok)
	require.Empty(t, grpcHeaders.Get("x-codefly-gateway-token"))
	require.Empty(t, grpcHeaders.Get("x-codefly-public-origin"))
}

// withGatewayRotation installs a current and a previous gateway credential
// with the previous one's expiry, restoring the package state afterwards.
func withGatewayRotation(t *testing.T, current, previous string, previousExpiresAt time.Time) {
	t.Helper()
	savedCurrent, savedPrevious, savedExpiresAt := gatewayToken, previousGatewayToken, previousGatewayTokenExpiresAt
	t.Cleanup(func() {
		SetGatewayToken(savedCurrent)
		SetPreviousGatewayToken(savedPrevious)
		SetPreviousGatewayTokenExpiresAt(savedExpiresAt)
	})
	SetGatewayToken(current)
	SetPreviousGatewayToken(previous)
	SetPreviousGatewayTokenExpiresAt(previousExpiresAt)
}

// gatewayFactTrusted reports whether a Connect request stamped with token has
// what that credential vouches for believed: the public origin beside it.
func gatewayFactTrusted(t *testing.T, token string) bool {
	t.Helper()
	const origin = "http://localhost:54321"
	ctx, err := (&connectPolicyInterceptor{}).authorize(context.Background(), "/saas.accounts.v1.AuthService/BeginOAuth", http.Header{
		"X-Codefly-Gateway-Token": {token},
		publicOriginHeader:        {origin},
	})
	require.NoError(t, err)
	verified, ok := auth.VerifiedPublicOrigin(ctx)
	return ok && verified == origin
}

// Rotating the gateway credential rolls auth-gateway onto a new value while
// accounts already holds it as current and the old one as previous; what a
// gateway pod still stamping the old value vouches for is believed until the
// previous slot is emptied, and never after.
func TestPreviousGatewayTokenIsTrustedOnlyDuringRotation(t *testing.T) {
	withGatewayRotation(t, "incoming-gateway-token", "outgoing-gateway-token", time.Now().Add(time.Hour))

	for _, token := range []string{"incoming-gateway-token", "outgoing-gateway-token"} {
		require.True(t, gatewayFactTrusted(t, token), "%s must be trusted mid-rotation", token)
	}
	require.False(t, validGatewayToken("some-other-token"))
	require.False(t, validGatewayToken(""))

	SetPreviousGatewayToken("")
	require.True(t, validGatewayToken("incoming-gateway-token"))
	require.False(t, validGatewayToken("outgoing-gateway-token"), "a retired credential proves nothing")
	require.False(t, gatewayFactTrusted(t, "outgoing-gateway-token"), "without the credential the origin beside it is removed")
}

// A rotated-out gateway credential loses its authority at its expiry even when
// nobody empties the previous slot; the current credential is unaffected.
func TestPreviousGatewayTokenStopsMatchingAtItsExpiry(t *testing.T) {
	expiresAt := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	withGatewayRotation(t, "incoming-gateway-token", "outgoing-gateway-token", expiresAt)

	require.True(t, validGatewayTokenAt("outgoing-gateway-token", expiresAt.Add(-time.Hour)))
	require.True(t, validGatewayTokenAt("outgoing-gateway-token", expiresAt.Add(-time.Nanosecond)))
	require.False(t, validGatewayTokenAt("outgoing-gateway-token", expiresAt), "the window is open strictly before its expiry")
	require.False(t, validGatewayTokenAt("outgoing-gateway-token", expiresAt.Add(time.Hour)))
	require.True(t, validGatewayTokenAt("incoming-gateway-token", expiresAt.Add(time.Hour)), "the current credential has no expiry")
	require.False(t, validGatewayTokenAt("some-other-token", expiresAt.Add(-time.Hour)))

	SetPreviousGatewayTokenExpiresAt(time.Time{})
	require.False(t, validGatewayTokenAt("outgoing-gateway-token", expiresAt.Add(-time.Hour)),
		"a previous credential installed without an expiry proves nothing")
}

// The request path reads the real clock: a previous credential whose expiry has
// passed no longer vouches for anything through the interceptor.
func TestExpiredPreviousGatewayTokenVouchesForNothing(t *testing.T) {
	withGatewayRotation(t, "incoming-gateway-token", "outgoing-gateway-token", time.Now().Add(-time.Second))

	require.True(t, gatewayFactTrusted(t, "incoming-gateway-token"))
	require.False(t, validGatewayToken("outgoing-gateway-token"))
	require.False(t, gatewayFactTrusted(t, "outgoing-gateway-token"), "without the credential the origin beside it is removed")
}
