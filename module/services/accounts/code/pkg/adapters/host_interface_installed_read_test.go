package adapters

// Beyond the suite: what stands between this host's installed content-read
// class and the shared access core. The class's contexts are minted by this
// host's own Work Context service (exchangeInstalledBinding), and the access
// core decides only on a capability the authority core verified
// (authority.Service.AccessCaller). The case mints one through the production
// path and holds both halves: this host's own verifier and live re-resolution
// admit it, and the access core refuses it before it decides anything. That is
// why access.Config.InstalledContentRead is not set and the suite's
// owner-alone leg of H11 is not run here (business.Service.newAccessService).

import (
	"context"
	"fmt"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	corework "github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/auth"
	"accounts/pkg/business"
	accessv1 "accounts/pkg/gen/host/access/v1"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

const (
	installedReader      = "conformance-content-reader"
	accessReadStore      = "access-store"
	accessReadKind       = "access.document"
	accessReadCollection = "access.collection"
)

// installedReaderModule is a module page whose roles name the access store's
// documents and whose one binding reads them there. It checks owners, since
// what its roles reach at a store that checks them is owner-selected. The
// harness delivers and installs it before any envelope is written.
func installedReaderModule(page *solutionhost.Frontend) conformanceModule {
	note, document := wireScope(installedReader+".note", "read"), wireScope(accessReadKind, "read")
	return conformanceModule{alias: installedReader, ceilings: []*authorityv1.WorkScopeV1{note},
		page: page, installationRole: domain.NoInstallationRole,
		roles:    map[string][]*authorityv1.WorkScopeV1{"admin": {note, document}, "user": {note, document}},
		bindings: []solutionhost.AuthorityBinding{{ID: "content", Audience: accessReadStore, Operations: map[string][]string{"invoke": {accessReadKind + ":read"}}}}}
}

// accessReadHarness is what the case needs of the harness.
type accessReadHarness struct {
	ctx        context.Context
	conn       grpc.ClientConnInterface
	core       *authority.Service
	credential func(string) string
	// grant writes the next envelope revision with principals (a JSON object
	// body keyed by module) and derives the registry from it.
	grant func(principals string)
	// admin administers the organization; reader is the session of readerID,
	// who holds the user role on the reader module's installation.
	admin, reader context.Context
	readerID      string
}

// testInstalledContentReadIsRefusedByTheAccessCore runs among the harness's
// last cases: the envelope it writes becomes every module's ceiling.
func testInstalledContentReadIsRefusedByTheAccessCore(t *testing.T, h accessReadHarness) {
	// The class is an envelope's to declare: the binding marked content_read,
	// and the store's kinds in its own grant.
	h.grant(fmt.Sprintf(`%q:{"grant":{"tenant":%q,"resources":[%q],"operation_audiences":{"content":{"audience":%q,"delegation_mode":"content_read","invoke_scopes":[{"resource_kind":%q,"actions":["read"]}]}}}},`+
		`%q:{"grant":{"tenant":%q,"resources":[%q,%q]}}`,
		installedReader, fixtureOrganization, installedReader+".note", accessReadStore, accessReadKind,
		accessReadStore, fixtureOrganization, accessReadKind, accessReadCollection))

	// Organization RBAC bounds what a binding projects onto a person's own
	// session on this host's mints, so the reader holds the kind there too.
	permissions := gen.NewPermissionServiceClient(h.conn)
	role, err := permissions.CreateRole(h.admin, &gen.CreateRoleRequest{OrgId: fixtureOrganization, Name: "Access document reader",
		Permissions: []*gen.Permission{{Resource: accessReadKind, Action: "read"}}})
	require.NoError(t, err)
	_, err = permissions.AssignRole(h.admin, &gen.AssignRoleRequest{SubjectId: h.readerID, SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL, RoleId: role.GetRole().GetId(), OrgId: fixtureOrganization})
	require.NoError(t, err)

	// The production path: the person's own session at the reader module,
	// projected through its binding, then the module's exchange of it.
	parent, err := gen.NewWorkContextServiceClient(h.conn).StartTask(h.reader, &gen.StartTaskWorkContextRequest{OrgId: fixtureOrganization, TaskId: uuid.NewString(),
		Audience: installedReader, OperationBindings: []string{"content"}})
	require.NoError(t, err)
	issued, err := moduleExchange(t, h.credential, installedReader, "content", parent.GetToken())
	require.NoError(t, err)
	decoded, err := corework.Decode(issued.GetToken())
	require.NoError(t, err)
	child := decoded.Context()
	binding := child.GetOperationBinding().GetBindingId()
	require.True(t, business.NamesInstalledContentRead(binding), "the child seals an installed content-read binding: %q", binding)
	require.Equal(t, accessReadStore, child.GetAudience())
	require.Equal(t, h.readerID, child.GetOwnerPrincipalId())
	require.Len(t, child.GetActorChain(), 1)
	actor := child.GetActorChain()[0].GetPrincipalId()
	require.Equal(t, business.ModulePrincipalID(installedReader), actor, "the hop is the module's registry principal")

	// This host's own verifier reads it back, and its binding re-resolves live.
	_, err = WorkContextSingleton().readBack(h.ctx, issued.GetToken())
	require.NoError(t, err, "this host's Work Context service verifies what it minted")
	require.NoError(t, WorkContextSingleton().requireInstalledBinding(auth.WithVerifiedDatabaseIdentity(h.ctx, child.GetOwnerPrincipalId(), child.GetTenantId()), child))

	// The authority core holds neither the binding nor the hop's principal:
	// it names a binding "<organization>/<module>/<binding>" and a module by
	// its name, and it reads both from its own records.
	_, err = h.core.Seals().OperationBinding(h.ctx, binding)
	require.ErrorIs(t, err, corework.ErrNoBinding)
	_, err = h.core.Seals().PrincipalEpoch(h.ctx, actor)
	require.Error(t, err, "the core holds no principal by the module's registry id")

	// So the access core refuses the question at verification: an error, never
	// a decision, whatever the person is granted.
	_, err = accessv1.NewAccessServiceClient(h.conn).Check(h.ctx, &accessv1.CheckRequest{
		Token: issued.GetToken(), Actor: &authorityv1.WorkloadCredential{Credential: h.credential(accessReadStore)}, Action: "read",
		Placement: &accessv1.Placement{Resource: &accessv1.PlacedNode{Ref: &accessv1.ResourceRef{ResourceKind: accessReadKind, ResourceId: "installed-read-probe"}, OwnerId: h.readerID}}})
	require.Error(t, err, "a content-read context of this host's own service is refused by the access core, not decided")
	t.Logf("the access core refuses it: %v", err)
}
