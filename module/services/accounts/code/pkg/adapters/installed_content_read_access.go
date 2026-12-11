package adapters

// The installed content-read class as the access interface verifies it
// (business.InstalledContentReadVerifier): the same read back and the same
// live resolution of the binding CheckWorkContextRecordAccess holds a context
// of the class to, with the module asking attested by the access core from
// its workload credential instead of from this service's module caller.

import (
	"context"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/auth"
	"accounts/pkg/business"
)

// VerifyInstalledContentRead reads token back at full strength without
// spending it (a question is not a use), refuses one that names no installed
// content-read binding, and resolves the binding live.
func (s *WorkContextAuthorityServer) VerifyInstalledContentRead(ctx context.Context, token string) (*basev1.WorkContextV1, []*basev1.WorkScopeV1, error) {
	if service == nil || !s.configured() {
		return nil, nil, status.Error(codes.Unavailable, "Work Context authority is not configured")
	}
	ctx, release, err := service.BeginModuleAuthorityUse(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	verified, err := s.readBack(ctx, token)
	if err != nil {
		return nil, nil, refusedReadBack(ctx, err, status.Error(codes.Unauthenticated, "invalid viewer Work Context"))
	}
	claims := verified.Context()
	if !business.NamesInstalledContentRead(claims.GetOperationBinding().GetBindingId()) {
		return nil, nil, status.Error(codes.PermissionDenied, "installed binding child shape refused")
	}
	if err := s.InstalledContentReadLive(ctx, claims); err != nil {
		return nil, nil, err
	}
	return claims, verified.EffectiveScopes(), nil
}

// InstalledContentReadLive refuses claims whose installed binding, hop or
// authorization revision is no longer the one they were issued at.
func (s *WorkContextAuthorityServer) InstalledContentReadLive(ctx context.Context, claims *basev1.WorkContextV1) error {
	if service == nil || !s.configured() {
		return status.Error(codes.Unavailable, "Work Context authority is not configured")
	}
	if !business.NamesInstalledContentRead(claims.GetOperationBinding().GetBindingId()) {
		return status.Error(codes.PermissionDenied, "installed binding child shape refused")
	}
	return s.requireInstalledBinding(auth.WithVerifiedDatabaseIdentity(ctx, claims.GetOwnerPrincipalId(), claims.GetTenantId()), claims)
}
