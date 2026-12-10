package adapters

// This host's installed content-read class at the access interface. A context
// of the class is minted by this host's own Work Context service
// (exchangeInstalledBinding), against that service's records, so the authority
// core cannot verify one. The access core is therefore given this host's
// verifier for the class (business.accessAuthority) and decides it on its
// owner alone (access.Config.InstalledContentRead). The harness names the
// class to the suite (AccessCase.InstalledRead, the owner-alone leg of H11)
// through the production path, and the case beyond the suite holds what the
// suite does not ask.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	corework "github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// accessReadHarness is what the class needs of the harness.
type accessReadHarness struct {
	ctx        context.Context
	conn       grpc.ClientConnInterface
	core       *authority.Service
	credential func(string) string
	// grant writes the next envelope revision with principals (a JSON object
	// body keyed by module) and derives the registry from it.
	grant func(principals string)
	// admin administers the organization; signIn opens a fixture person's
	// session.
	admin  context.Context
	signIn func(fixtureToken string) context.Context
	// readerToken is the fixture token of readerID, who holds the user role
	// on the reader module's installation.
	readerToken, readerID string
	role                  string
}

// declare writes the envelope that declares the class: the reader's binding
// marked content_read (or, dropped, the reader with no binding at all), and
// the store's kinds in its own grant. An envelope is every principal's
// ceiling, so it also carries what the access suite delivers and installs
// under it, at both of its organizations: the store, and the three solutions
// with the bindings the suite declares for them.
func (h *accessReadHarness) declare(live bool) {
	scopes := func(pairs ...string) string {
		var out []string
		for i := 0; i < len(pairs); i += 2 {
			actions, _ := json.Marshal(strings.Split(pairs[i+1], ","))
			out = append(out, fmt.Sprintf(`{"resource_kind":%q,"actions":%s}`, pairs[i], actions))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	audience := func(id, invoke string) string {
		return fmt.Sprintf(`%q:{"audience":%q,"invoke_scopes":%s}`, id, accessReadStore, invoke)
	}
	store := audience("store", scopes(accessReadCollection, "admin,read,share", accessReadKind, "admin,read,share,write"))
	principals := []string{
		fmt.Sprintf(`%q:{"grant":{"cross_tenant":true,"resources":[%q,%q]}}`, accessReadStore, accessReadKind, accessReadCollection),
		fmt.Sprintf(`"access-a":{"grant":{"cross_tenant":true,"resources":["access-a.note"],"operation_audiences":{%s}}}`, store),
		fmt.Sprintf(`"access-b":{"grant":{"cross_tenant":true,"resources":["access-b.note"],"operation_audiences":{%s}}}`, store),
		fmt.Sprintf(`"access-c":{"grant":{"cross_tenant":true,"resources":["access-c.note"],"operation_audiences":{%s,%s}}}`, store, audience("reader", scopes(accessReadKind, "read"))),
	}
	binding := ""
	if live {
		binding = fmt.Sprintf(`,"operation_audiences":{"content":{"audience":%q,"delegation_mode":"content_read","invoke_scopes":%s}}`, accessReadStore, scopes(accessReadKind, "read"))
	}
	principals = append(principals, fmt.Sprintf(`%q:{"grant":{"tenant":%q,"resources":[%q]%s}}`, installedReader, fixtureOrganization, installedReader+".note", binding))
	h.grant(strings.Join(principals, ","))
}

// hold gives the reader the kind in organization RBAC, once: it bounds what a
// binding projects onto a person's own session on this host's mints.
func (h *accessReadHarness) hold(t *testing.T) {
	t.Helper()
	if h.role != "" {
		return
	}
	permissions := gen.NewPermissionServiceClient(h.conn)
	role, err := permissions.CreateRole(h.admin, &gen.CreateRoleRequest{OrgId: fixtureOrganization, Name: "Access document reader",
		Permissions: []*gen.Permission{{Resource: accessReadKind, Action: "read"}}})
	require.NoError(t, err)
	_, err = permissions.AssignRole(h.admin, &gen.AssignRoleRequest{SubjectId: h.readerID, SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL, RoleId: role.GetRole().GetId(), OrgId: fixtureOrganization})
	require.NoError(t, err)
	h.role = role.GetRole().GetId()
}

// issue is the production path: the person's own session at the reader
// module, projected through its binding, then the module's exchange of it.
func (h *accessReadHarness) issue(t *testing.T, person context.Context) (string, error) {
	t.Helper()
	parent, err := gen.NewWorkContextServiceClient(h.conn).StartTask(person, &gen.StartTaskWorkContextRequest{OrgId: fixtureOrganization, TaskId: uuid.NewString(),
		Audience: installedReader, OperationBindings: []string{"content"}})
	if err != nil {
		return "", err
	}
	issued, err := moduleExchange(t, h.credential, installedReader, "content", parent.GetToken())
	if err != nil {
		return "", err
	}
	return issued.GetToken(), nil
}

// installedRead names the class to the access suite: a context for the
// reader through the live binding of the reader module, whose installation is
// granted nothing, and the envelope revision that drops the binding.
func (h *accessReadHarness) installedRead(t *testing.T) *conformance.InstalledReadCase {
	return &conformance.InstalledReadCase{
		Issue: func(_ context.Context, fixtureToken string) (string, error) {
			if fixtureToken != h.readerToken {
				return "", fmt.Errorf("the harness seats %s on the reader module, not %s", h.readerToken, fixtureToken)
			}
			h.hold(t)
			return h.issue(t, h.signIn(fixtureToken))
		},
		Drop: func(context.Context) error {
			h.declare(false)
			return nil
		},
	}
}

// testInstalledContentReadIsDecidedOnItsOwnerAlone runs after the access
// suite, which delivers the store and drops the binding: it declares the
// class again and holds what the suite's leg does not ask.
func testInstalledContentReadIsDecidedOnItsOwnerAlone(t *testing.T, h *accessReadHarness) {
	h.declare(true)
	h.hold(t)
	person := h.signIn(h.readerToken)
	token, err := h.issue(t, person)
	require.NoError(t, err)
	decoded, err := corework.Decode(token)
	require.NoError(t, err)
	child := decoded.Context()
	binding := child.GetOperationBinding().GetBindingId()
	require.True(t, business.NamesInstalledContentRead(binding), "the child seals an installed content-read binding: %q", binding)
	require.Equal(t, accessReadStore, child.GetAudience())
	require.Equal(t, h.readerID, child.GetOwnerPrincipalId())
	require.Len(t, child.GetActorChain(), 1)
	require.Equal(t, business.ModulePrincipalID(installedReader), child.GetActorChain()[0].GetPrincipalId(), "the hop is the module's registry principal")

	// The authority core holds neither the binding nor the hop's principal,
	// so it cannot verify the context: this host's own verifier does.
	_, err = h.core.Seals().OperationBinding(h.ctx, binding)
	require.ErrorIs(t, err, corework.ErrNoBinding)
	_, err = h.core.Verify(h.ctx, token, child.GetAudience())
	require.Error(t, err, "the authority core does not verify a context of this host's own class")
	require.NoError(t, WorkContextSingleton().requireInstalledBinding(auth.WithVerifiedDatabaseIdentity(h.ctx, child.GetOwnerPrincipalId(), child.GetTenantId()), child))

	access := accessv1.NewAccessServiceClient(h.conn)
	ask := func(token, module, action, id, owner string) (*accessv1.CheckResponse, error) {
		return access.Check(h.ctx, &accessv1.CheckRequest{
			Token: token, Actor: &authorityv1.WorkloadCredential{Credential: h.credential(module)}, Action: action,
			Placement: &accessv1.Placement{Resource: &accessv1.PlacedNode{Ref: &accessv1.ResourceRef{ResourceKind: accessReadKind, ResourceId: id}, OwnerId: owner}}})
	}
	const stranger = "00000000-0000-7000-8000-0000000000a1"
	require.NotEqual(t, stranger, h.readerID)

	// Decided, not refused: the reader's own document is theirs by the owner
	// the store attests, and the installed module, granted nothing, is no
	// subject of the decision.
	own, err := ask(token, accessReadStore, "read", "installed-read-own", h.readerID)
	require.NoError(t, err)
	require.Equal(t, accessv1.Decision_DECISION_ALLOWED, own.GetDecision(), own.GetReason())
	require.Equal(t, "installed-content read: the viewer holds the resource", own.GetReason())
	require.Equal(t, []accessv1.Basis{accessv1.Basis_BASIS_ROLE_SCOPE}, own.GetViewerBases())

	// The capability's unscoped read is a ceiling, never a selection: a
	// document of somebody else's that nobody shared is denied.
	other, err := ask(token, accessReadStore, "read", "installed-read-other", stranger)
	require.NoError(t, err)
	require.Equal(t, accessv1.Decision_DECISION_DENIED, other.GetDecision(), other.GetReason())
	require.Empty(t, other.GetViewerBases())

	// It reads and nothing else, and it is asked about by the one module
	// serving the kind, the one it is addressed to.
	_, err = ask(token, accessReadStore, "write", "installed-read-own", h.readerID)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	_, err = ask(token, installedReader, "read", "installed-read-own", h.readerID)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "does not serve")

	// A kill switch on the person refuses the question at once, although
	// this host's Work Context service still reads the context back; lifting
	// it restores nothing already refused, and a new context is decided.
	_, err = h.core.SuspendAsHost(h.ctx, "conformance-operator", authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: h.readerID, Organization: fixtureOrganization, Reason: "installed content read under suspension"})
	require.NoError(t, err)
	_, err = ask(token, accessReadStore, "read", "installed-read-own", h.readerID)
	require.Error(t, err, "a suspended person's installed content read is refused, not decided")
	_, err = h.core.ResumeAsHost(h.ctx, "conformance-operator", authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: h.readerID, Organization: fixtureOrganization})
	require.NoError(t, err)
	token, err = h.issue(t, h.signIn(h.readerToken))
	require.NoError(t, err)
	own, err = ask(token, accessReadStore, "read", "installed-read-own", h.readerID)
	require.NoError(t, err)
	require.Equal(t, accessv1.Decision_DECISION_ALLOWED, own.GetDecision(), own.GetReason())

	// The binding dropped, the context names the class and is not live: the
	// question is refused, never decided as ordinary delegation.
	h.declare(false)
	_, err = ask(token, accessReadStore, "read", "installed-read-own", h.readerID)
	require.Error(t, err, "an installed content read through a dropped binding is refused")
}
