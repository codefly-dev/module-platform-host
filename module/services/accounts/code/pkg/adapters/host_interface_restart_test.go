//go:build !pure

package adapters

// A restart of this host, beyond the shared suite. The production profile's
// restart cases hold installations, roles, spent capabilities, deliveries,
// ended sessions, suspensions and delegations; these hold what no shared case
// restarts a host over (docs/production-profile.md, "What is required and not
// yet held by a case"): an approved service dependency, a synthetic identity
// and one that was removed, an agent's tool declaration, the fixture's own
// teams and installations as an administrator and an operator left them, and
// the revisions, which a restart does not move. Then a second start of
// accounts beside the first, over the same store: this host runs replicas,
// so the second one starts, and each decides from what the other wrote.

import (
	"context"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

const (
	restartMaya, restartRemi = "00000000-0000-7000-8000-0000000000b1", "00000000-0000-7000-8000-0000000000b2"
	restartBob               = "00000000-0000-7000-8000-0000000000a3"
	// The service-dependency composition: a counter that reads a vault's
	// blobs while it serves Summarize, reached through a front solution.
	restartFront, restartCounter, restartVault = "restart-front", "restart-counter", "restart-vault"
	restartSummarize                           = "/restart.Counter/Summarize"
	// The module whose workload mints the synthetic identities.
	restartMinter                         = "restart-minter"
	restartSynthetic, restartSyntheticOff = "synthetic:restart-smoke", "synthetic:restart-removed"
)

// restartProbe asks the host that serves now, over the wire.
type restartProbe struct {
	t *testing.T
	h *restartableHost
}

func (r restartProbe) authority() authorityv1.AuthorityServiceClient {
	return authorityv1.NewAuthorityServiceClient(r.h.process().conn)
}

func (r restartProbe) signIn(token string) context.Context {
	r.t.Helper()
	sess, err := sessionv1.NewSessionServiceClient(r.h.process().conn).SignIn(r.h.ctx, &sessionv1.SignInRequest{FixtureToken: token})
	require.NoError(r.t, err, "sign in %s", token)
	return metadata.AppendToOutgoingContext(r.h.ctx, "authorization", "Bearer "+sess.GetBearer())
}

// issue asks, as the person token signs in, for what they hold at audience.
func (r restartProbe) issue(token, audience string) (string, error) {
	r.t.Helper()
	out, err := r.authority().Issue(r.signIn(token), &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: audience})
	return out.GetToken(), err
}

func (r restartProbe) check(token, audience string) error {
	_, err := r.authority().Check(r.h.ctx, &authorityv1.CheckRequest{Token: token, Audience: audience})
	return err
}

// mint asks for a synthetic identity's capability at the desk, as the
// minter's workload.
func (r restartProbe) mint(identity string) error {
	_, err := r.authority().Issue(r.h.ctx, &authorityv1.IssueRequest{
		As:    &authorityv1.IssueRequest_Synthetic{Synthetic: &authorityv1.SyntheticIdentityRef{IdentityId: identity}},
		Actor: &authorityv1.WorkloadCredential{Credential: r.h.credential(restartMinter, restartMinter)}, Audience: restartSeededTarget})
	return err
}

// agent asks, as the desk's installation acting for itself, for everything
// it holds there, and answers the actions it is issued on its items.
func (r restartProbe) agent(installation string) []string {
	r.t.Helper()
	out, err := r.authority().Issue(r.h.ctx, &authorityv1.IssueRequest{
		As:    &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: installation}},
		Actor: &authorityv1.WorkloadCredential{Credential: r.h.credential(restartSeededTarget, restartSeededTarget)}, Audience: restartSeededTarget})
	require.NoError(r.t, err, "the desk's installation acts for itself")
	var actions []string
	for _, scope := range out.GetContext().GetAuthorityScopes() {
		if scope.GetResourceKind() == restartSeededTarget+".item" {
			actions = append(actions, scope.GetActions()...)
		}
	}
	slices.Sort(actions)
	return slices.Compact(actions)
}

// consume is the counter's hop to the vault on a capability Remi was issued
// at the counter through the front, exercising operation.
func (r restartProbe) consume(operation string) error {
	r.t.Helper()
	_, err := r.authority().Issue(r.h.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: r.atCounter()},
		Actor: &authorityv1.WorkloadCredential{Credential: r.h.credential(restartCounter, restartCounter)}, OperationBindingId: "vault", Audience: restartVault, Operation: operation})
	return err
}

// atCounter is a capability Remi is issued at the counter through the front.
func (r restartProbe) atCounter() string {
	r.t.Helper()
	root, err := r.authority().Issue(r.signIn(restartSeededToken), &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}},
		Audience: restartFront, OperationBindingId: "counter"})
	require.NoError(r.t, err, "Remi is issued at the front")
	atCounter, err := r.authority().Issue(r.h.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root.GetToken()},
		Actor: &authorityv1.WorkloadCredential{Credential: r.h.credential(restartFront, restartFront)}, OperationBindingId: "counter", Audience: restartCounter})
	require.NoError(r.t, err, "the front hops to the counter")
	return atCounter.GetToken()
}

// installations is Acme's installations as its administrator lists them, by
// target: the status and the revision of each.
func (r restartProbe) installations() map[string]*installationv1.Installation {
	r.t.Helper()
	listed, err := installationv1.NewInstallationServiceClient(r.h.process().conn).List(r.signIn("dev-alice"), &installationv1.ListRequest{OrganizationId: fixtureOrganization})
	require.NoError(r.t, err)
	out := map[string]*installationv1.Installation{}
	for _, inst := range listed.GetInstallations() {
		out[inst.GetTarget()] = inst
	}
	return out
}

func requireRefused(t *testing.T, err error, code codes.Code, what string) {
	t.Helper()
	require.Equal(t, code, status.Code(err), "%s: %v", what, err)
}

func TestAccountsKeepsAcrossARestartWhatNoSharedCaseRestartsItOver(t *testing.T) {
	ctx := restartDependencies(t)
	h := newRestartableHost(t, ctx)
	h.compose(t)
	probe := restartProbe{t: t, h: h}
	// The hooks the production profile's restart cases drive, on this run too.
	hooks := h.restartCase("dev-bob")
	first := h.process()
	alex := authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}
	desk := installedModule(t, ctx, first.core, alex, restartSeededTarget)
	shelf := installedModule(t, ctx, first.core, alex, restartShelf)

	// The fixture's own seats: Maya through the finance team, Remi directly.
	_, err := probe.issue("fixture-maya", restartSeededTarget)
	require.NoError(t, err, "Maya holds the desk's user role through the finance team the fixture seeds")
	_, err = probe.issue(restartSeededToken, restartSeededTarget)
	require.NoError(t, err, "Remi holds the desk's user role by the fixture's direct grant")
	// An administrator takes Maya off the team, and the host's operator
	// uninstalls the shelf.
	finance := teamNamed(t, ctx, first.svc, fixtureOrganization, "Finance")
	require.NoError(t, first.svc.RemoveTeamMember(ctx, conformanceAlex, &gen.RemoveTeamMemberRequest{TeamId: finance, UserId: restartMaya}))
	_, err = probe.issue("fixture-maya", restartSeededTarget)
	requireRefused(t, err, codes.PermissionDenied, "Maya, taken off the team, before the restart")
	require.NoError(t, hooks.Uninstall(ctx, shelf))
	require.NotEqual(t, installationv1.Installation_STATUS_ACTIVE, probe.installations()[restartShelf].GetStatus())

	// Work nobody is present for: two synthetic identities, one removed
	// again, minted by the minter's workload, and the desk's agent bounded
	// by a tool that reads.
	deliverModule(t, ctx, first.conn, h.releaseSigner, conformanceModule{alias: restartMinter, ceilings: []*authorityv1.WorkScopeV1{wireScope(restartMinter+".run", "read")}})
	require.NoError(t, consentModule(ctx, first.svc, first.store, fixtureOrganization, conformanceAlex, restartMinter))
	for _, identity := range []string{restartSynthetic, restartSyntheticOff} {
		require.NoError(t, first.svc.ConfigureSyntheticIdentityAsOperator(ctx, conformanceOperator, domain.SyntheticIdentity{ID: identity, Organization: fixtureOrganization, Minters: []string{restartMinter}}))
		_, err := first.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: desk, Role: domain.UserRole, PersonID: identity})
		require.NoError(t, err)
		require.NoError(t, probe.mint(identity), "%s is minted once configured", identity)
	}
	_, err = first.svc.RemoveSyntheticIdentityAsOperator(ctx, conformanceOperator, restartSyntheticOff)
	require.NoError(t, err)
	require.Error(t, probe.mint(restartSyntheticOff), "a removed identity is minted nothing before the restart")
	require.Equal(t, []string{"read", "write"}, probe.agent(desk), "the desk's agent holds what its role holds while no tool is declared")
	item := restartSeededTarget + ".item"
	require.NoError(t, first.svc.DeclareAgentToolsAsOperator(ctx, conformanceOperator, fixtureOrganization, restartSeededTarget,
		[]domain.AgentTool{{Name: "read-items", Audience: restartSeededTarget, Scopes: []*basev1.WorkScopeV1{coreScope(item, "read")}}}))
	require.Equal(t, []string{"read"}, probe.agent(desk), "the desk's agent is cut to what its tool declares")

	// A declared service dependency, approved at the front's install.
	blob, note := restartVault+".blob", restartCounter+".note"
	deliverModule(t, ctx, first.conn, h.releaseSigner, conformanceModule{alias: restartVault, ceilings: []*authorityv1.WorkScopeV1{wireScope(blob, "read", "write")},
		methods: []*compositionv1.MethodPolicyV1{{Method: "/restart.Vault/Get", Requires: []*authorityv1.WorkScopeV1{wireScope(blob, "read")}}}})
	deliverModule(t, ctx, first.conn, h.releaseSigner, conformanceModule{alias: restartCounter, ceilings: []*authorityv1.WorkScopeV1{wireScope(note, "read", "write")},
		methods:      []*compositionv1.MethodPolicyV1{{Method: restartSummarize, Requires: []*authorityv1.WorkScopeV1{wireScope(note, "read")}}},
		bindings:     []solutionhost.AuthorityBinding{{ID: "vault", Audience: restartVault, Operations: map[string][]string{"invoke": {blob + ":read", blob + ":write"}}}},
		dependencies: []solutionhost.ServiceDependency{{Method: restartSummarize, Binding: "vault", Scopes: []string{blob + ":read"}}}})
	for _, module := range []string{restartVault, restartCounter} {
		require.NoError(t, consentModule(ctx, first.svc, first.store, fixtureOrganization, conformanceAlex, module))
	}
	page := restartFront + ".page"
	deliverSolution(t, ctx, first.conn, h.releaseSigner, conformanceSolution{alias: restartFront, generation: 1,
		ceilings: []*authorityv1.WorkScopeV1{wireScope(page, "read")},
		roles: map[string][]*authorityv1.WorkScopeV1{
			domain.AdminRole: {wireScope(page, "read"), wireScope(note, "read", "write")},
			domain.UserRole:  {wireScope(page, "read"), wireScope(note, "read")}},
		bindings: []solutionhost.AuthorityBinding{{ID: "counter", Audience: restartCounter, Operations: map[string][]string{"invoke": {note + ":read", note + ":write"}}}}})
	front, err := installConformanceSolution(ctx, first.svc, first.core, restartFront, "", conformanceAlex)
	require.NoError(t, err)
	require.Equal(t, domain.Active, front.Status)
	_, err = first.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: front.ID, Role: domain.UserRole, PersonID: restartRemi})
	require.NoError(t, err)
	require.NoError(t, probe.consume("dependency:"+restartSummarize), "the declared, approved dependency is admitted before the restart")
	requireRefused(t, probe.consume(""), codes.PermissionDenied, "the counter's hop exercising no dependency, before the restart")

	held, err := probe.issue(restartSeededToken, restartSeededTarget)
	require.NoError(t, err)
	revision := first.organizationRevision(t, ctx)
	before := probe.installations()

	hooks.Restart(t)
	restarted := h.process()
	require.NotSame(t, first.conn, h.connect(t))
	require.NotSame(t, first.store, restarted.store)
	require.NotSame(t, first.svc, restarted.svc)
	require.NotSame(t, first.core, restarted.core)

	t.Run("a restart moves no revision and no installation", func(t *testing.T) {
		require.Equal(t, revision, restarted.organizationRevision(t, ctx), "the organisation's authorization revision")
		after := probe.installations()
		require.Len(t, after, len(before))
		for target, was := range before {
			require.Equal(t, was.GetId(), after[target].GetId(), "%s", target)
			require.Equal(t, was.GetStatus(), after[target].GetStatus(), "%s", target)
			require.GreaterOrEqual(t, after[target].GetRevision(), was.GetRevision(), "%s: a revision never goes backwards", target)
		}
		require.NoError(t, probe.check(held, restartSeededTarget), "a capability issued before the restart is admitted after it")
	})
	t.Run("the fixture puts nobody back on a team and installs nothing again", func(t *testing.T) {
		_, err := probe.issue("fixture-maya", restartSeededTarget)
		requireRefused(t, err, codes.PermissionDenied, "Maya, taken off the team before the restart")
		_, err = probe.issue(restartSeededToken, restartSeededTarget)
		require.NoError(t, err, "Remi's grant, which nobody revoked, stands")
		require.NotEqual(t, installationv1.Installation_STATUS_ACTIVE, probe.installations()[restartShelf].GetStatus(), "the shelf the operator uninstalled")
		_, err = probe.issue("dev-alice", restartShelf)
		require.Error(t, err, "nothing is issued at the uninstalled shelf")
	})
	t.Run("a synthetic identity stays configured and a removed one stays removed", func(t *testing.T) {
		require.NoError(t, probe.mint(restartSynthetic))
		require.Error(t, probe.mint(restartSyntheticOff))
	})
	t.Run("an agent stays bounded by what its tools declare", func(t *testing.T) {
		require.Equal(t, []string{"read"}, probe.agent(desk))
	})
	t.Run("an approved service dependency stays approved, and nothing else is admitted", func(t *testing.T) {
		require.NoError(t, probe.consume("dependency:"+restartSummarize))
		requireRefused(t, probe.consume(""), codes.PermissionDenied, "the counter's hop exercising no dependency")
	})

	// Replicas: a second start of accounts over the same store, beside the
	// one that serves. It starts, and it decides from the store.
	t.Run("a second start beside the first decides from what the first wrote, and the first from what it writes", func(t *testing.T) {
		// This host is served by replicas over one store, so a second start
		// is not refused, which is what the shared case asks of a host one
		// process serves (docs/production-profile.md, "one process, or
		// replicas over a store they share").
		require.NoError(t, hooks.SecondProcess(t), "a second start over the store is refused: accounts could not run a second replica, or be rolled out")
		second, err := h.assemble(t)
		require.NoError(t, err)
		t.Cleanup(second.stop)
		require.NoError(t, h.decide(t, second))
		require.Equal(t, revision, restarted.organizationRevision(t, ctx), "the second start moved the organisation's revision")
		checkAtSecond := func(token string) error {
			_, _, err := second.core.Check(ctx, token, restartSeededTarget)
			return err
		}
		require.NoError(t, checkAtSecond(held), "the second start admits what the first issued")

		// Revoked through the first, refused by the second on its next check.
		admin := probe.signIn("dev-alice")
		_, err = installationv1.NewInstallationServiceClient(restarted.conn).RevokeRole(admin, &installationv1.RevokeRoleRequest{
			OrganizationId: fixtureOrganization, InstallationId: desk, Role: domain.UserRole, PersonId: restartRemi})
		require.NoError(t, err)
		require.Error(t, checkAtSecond(held), "the second start admits a capability whose role the first revoked")

		// Granted through the second, issued by the first.
		_, err = second.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: desk, Role: domain.UserRole, PersonID: restartBob})
		require.NoError(t, err)
		granted, err := probe.issue("dev-bob", restartSeededTarget)
		require.NoError(t, err, "the first start issues on a role the second granted")

		// Spent at the first, refused by the second: one replay store.
		once, err := hooks.SingleUse(ctx, restartSeededTarget)
		require.NoError(t, err)
		require.NoError(t, probe.check(once, restartSeededTarget))
		require.ErrorContains(t, checkAtSecond(once), "already consumed")

		// Suspended through the second, refused by the first; lifted there,
		// served again here.
		suspend := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: restartBob, Organization: fixtureOrganization, Reason: "restart: stopped at the second start"}
		_, err = second.svc.SuspendAsOperator(ctx, conformanceOperator, suspend)
		require.NoError(t, err)
		require.ErrorContains(t, probe.check(granted, restartSeededTarget), "suspended")
		_, err = second.svc.ResumeAsOperator(ctx, conformanceOperator, suspend)
		require.NoError(t, err)
		require.NoError(t, probe.check(granted, restartSeededTarget))

		// A session ended at the first: what it was issued is refused by the
		// second, which never held the session.
		session, err := sessionv1.NewSessionServiceClient(restarted.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-bob"})
		require.NoError(t, err)
		ofSession := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+session.GetBearer())
		issued, err := probe.authority().Issue(ofSession, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
		require.NoError(t, err)
		require.NoError(t, checkAtSecond(issued.GetToken()))
		_, err = sessionv1.NewSessionServiceClient(restarted.conn).End(ofSession, &sessionv1.EndRequest{})
		require.NoError(t, err)
		require.ErrorContains(t, checkAtSecond(issued.GetToken()), "no open session", "the second start admits a capability whose session the first ended")

		// A module withdrawn through the first: the second, whose own delivery
		// pass has not run since, admits nothing addressed to it from its next
		// check. What the second holds of the composition in memory decides
		// nothing here: the check reads the module from the store.
		counter := installedModule(t, ctx, restarted.core, alex, restartCounter)
		atCounter := probe.atCounter()
		_, _, err = second.core.Check(ctx, atCounter, restartCounter)
		require.NoError(t, err, "the second start admits a capability addressed to the counter while it is delivered")
		require.NoError(t, hooks.Uninstall(ctx, counter), "the counter's withdrawal, delivered to the first start")
		_, _, err = second.core.Check(ctx, atCounter, restartCounter)
		require.Error(t, err, "the second start admits a capability addressed to a module the first withdrew")
		require.Error(t, probe.check(atCounter, restartCounter), "the first start admits a capability addressed to the module it withdrew")
	})
}
