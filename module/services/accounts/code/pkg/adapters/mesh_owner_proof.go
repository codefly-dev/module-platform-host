//go:build meshproof && !pure

package adapters

import (
	"context"
	"net/http"
	"testing"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/gen/saas/accounts/v1/accountsv1connect"

	"connectrpc.com/connect"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
)

// MeshDatasourceHandler exposes the real Connect receiver and interceptor
// to the isolated waypoint fixture. Restore the test process's singletons.
func MeshDatasourceHandler(t *testing.T, svc *business.Service, cfg WorkContextAuthorityConfiguration) http.Handler {
	t.Helper()
	oldService, oldAuthority := service, workContextSingleton
	t.Cleanup(func() { service, workContextSingleton = oldService, oldAuthority })
	service = svc
	workContextSingleton = &WorkContextAuthorityServer{}
	workContextSingleton.Configure(cfg)
	_, handler := accountsv1connect.NewDatasourceServiceHandler(&datasourceConnectHandler{svc: svc},
		connect.WithInterceptors(connectAuthInterceptor(nil)))
	return handler
}

// ReadMeshSourceForTest exercises the receiver below its transport interceptor.
// It accepts only the fixture's single solution hop and no HTTP identity input.
// It does not establish a transport between a waypoint and the receiver.
func ReadMeshSourceForTest(t *testing.T, ctx context.Context, svc *business.Service, verified *workcontext.Verified, principal string, req *gen.ListSourceOperationsRequest) (*gen.ListSourceOperationsResponse, error) {
	t.Helper()
	oldService := service
	service = svc
	defer func() { service = oldService }()
	claims := verified.Context()
	require.Equal(t, business.SourceOperationAudience, claims.GetAudience())
	require.Equal(t, business.PrincipalKindHuman, claims.GetOwnerPrincipalKind())
	require.Equal(t, workcontext.ReplayIdempotent, claims.GetReplayPolicy())
	require.NotEmpty(t, claims.GetOwnerPrincipalId())
	require.NotEmpty(t, claims.GetTenantId())
	require.Len(t, claims.GetActorChain(), 1)
	hop := claims.GetActorChain()[0]
	require.Equal(t, business.PrincipalKindService, hop.GetPrincipalKind())
	require.Len(t, hop.GetGrantedScopes(), 1)
	require.NotEmpty(t, principal)
	require.Equal(t, principal, hop.GetGrantedScopes()[0].GetResourceOwnerId())
	ctx = stampRequestIdentity(ctx, auth.OrdinaryRequestIdentity(claims.GetOwnerPrincipalId(), claims.GetTenantId()), auth.Assurance{})
	ctx = auth.WithVerifiedActor(ctx, &auth.Actor{Subject: hop.GetPrincipalId()})
	ctx = context.WithValue(ctx, sourceOperationContextKey{}, claims)
	res, err := (&datasourceConnectHandler{svc: svc}).ListSourceOperations(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
