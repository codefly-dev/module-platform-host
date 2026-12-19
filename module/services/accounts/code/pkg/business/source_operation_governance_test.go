package business

import (
	"context"
	"crypto/ed25519"
	"testing"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Keep membership and the source boundary grant live across role withdrawal.
type governedOperationStore struct{ *decisionJournal }

func (s governedOperationStore) GetDatasourceSource(context.Context, string, string) (*DatasourceSource, error) {
	return &DatasourceSource{ID: "source", OrgID: "acme", BoundaryNodeID: "node", Governance: &SourceGovernance{InstallationID: "installed"}}, nil
}
func (s governedOperationStore) GetOrgMembership(context.Context, string, string) (*gen.OrgMembership, error) {
	return &gen.OrgMembership{Role: gen.OrgRole_ORG_ROLE_MEMBER}, nil
}
func (s governedOperationStore) CanReadScopeNode(context.Context, string, string, gen.SubjectKind, string, string, string) (bool, error) {
	return true, nil
}

func TestSourceOperationsLoseAccessWithInstallationRole(t *testing.T) {
	ctx := t.Context()
	svc, journal := decisionService(t)
	svc.store = governedOperationStore{journal}
	store := journal.core
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	core, err := authority.New(store, authority.Config{Issuer: "https://authority.example.com", KeyID: "test", Signer: private, Keys: staticKeys{"test": public}, Replay: workcontext.NewMemoryReplayStore(), HostInstallsModules: true})
	require.NoError(t, err)
	svc.authorityCoreState().core = core
	store.PutOrganization(domain.Organization{ID: "acme", Name: "Acme"})
	store.PutPerson(domain.Person{ID: "reader", Organization: "acme", Roles: []string{"reader"}})
	store.PutPerson(domain.Person{ID: "admin", Organization: "acme", Roles: []string{"admin"}})
	read := []*basev1.WorkScopeV1{{ResourceKind: "records", Actions: []string{"read"}}}
	_, err = core.ApplyModule(ctx, domain.Module{Name: "records", Principal: "records", Kind: domain.KindModule, Generation: 1, ResourceKinds: read, Page: true, InstallationRole: domain.NoInstallationRole, Roles: map[string][]*basev1.WorkScopeV1{domain.AdminRole: read, domain.UserRole: read}})
	require.NoError(t, err)
	require.NoError(t, store.Write(ctx, func(tx authority.Tx) error {
		return tx.PutInstallation(domain.Installation{ID: "installed", Organization: "acme", Target: "records", Status: domain.Active, Revision: 1})
	}))
	grant := authority.RoleRequest{Organization: "acme", InstallationID: "installed", Role: domain.UserRole, PersonID: "reader"}
	_, err = core.GrantRoleAsHost(ctx, grant)
	require.NoError(t, err)
	_, err = core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: "installed", Role: domain.AdminRole, PersonID: "admin"})
	require.NoError(t, err)
	check := func(action string) error {
		_, err := svc.sourceOperationAccess(ctx, SourceHolderFor("reader", ""), "reader", "acme", "source", action)
		return err
	}
	require.NoError(t, check("invoke"))
	require.NoError(t, check("read"))
	_, removed, err := core.RevokeRoleReporting(ctx, authority.Person{ID: "admin", Organization: "acme"}, grant)
	require.NoError(t, err)
	require.True(t, removed)
	for _, action := range []string{"invoke", "read"} {
		require.Equal(t, codes.PermissionDenied, status.Code(check(action)))
	}
}
