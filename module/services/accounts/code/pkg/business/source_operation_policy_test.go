//go:build pure

package business

import (
	"context"
	"testing"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"

	compositionv1 "accounts/pkg/gen/host/composition/v1"
)

func TestHostSourceOperationPolicyReserved(t *testing.T) {
	ctx := context.Background()
	core := pairCore(t)
	svc := &Service{authorityCore: &authorityCoreState{core: core}}
	_, err := core.ApplyModule(ctx, sourceOperationPolicy())
	require.NoError(t, err)
	named := fixtureManifest(t, SourceOperationAudience, 2)
	other := fixtureManifest(t, "reader", 2)
	other.Authority = &solutionhost.Authority{Principal: SourceOperationAudience}
	for _, manifest := range []*solutionhost.ModuleManifest{named, withdrawalOf(t, named, 3), other} {
		raw, err := solutionhost.SignedPayload(manifest)
		require.NoError(t, err)
		req := &compositionv1.ApplyManifestRequest{Carrier: &compositionv1.SignedManifestV1{Document: raw}}
		require.ErrorContains(t, svc.precheckCoreModule(ctx, req), "reserved")
		_, err = svc.applyCoreModule(ctx, manifest, raw, nil)
		require.ErrorContains(t, err, "reserved")
	}
	held, err := core.Composed(ctx, SourceOperationAudience)
	require.NoError(t, err)
	require.Equal(t, uint64(1), held.Generation)
	require.Len(t, held.Methods, 3)
}
