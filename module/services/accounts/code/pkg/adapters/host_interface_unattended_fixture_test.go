package adapters

// What the harness states for work nobody is present for: a synthetic
// identity and an agent's tool declaration, configured through this host's
// own operator paths over its store (business.Service's ...AsOperator), and
// the decisions the core told this host, admitted checks included, read from
// the tap the business service exposes for it.

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

const (
	// unattendedSolution is a solution composed for the unattended cases
	// alone, installed at Acme: its agent's role reads and writes its notes
	// and example records at documents, and its tools declare reading them
	// and nothing else.
	unattendedSolution = "conformance-unattended"
	// unattendedMinter is the delivered module whose workload mints the
	// synthetic identity: installed at Acme, so a suspension can name it.
	unattendedMinter = "conformance-minter"
	// unattendedIdentity is the synthetic identity, tied to Acme.
	unattendedIdentity = "synthetic:conformance-smoke"
	// unattendedMember is a person of Acme holding the same role as the
	// identity, the suite's control; unattendedMemberToken signs them in.
	unattendedMember      = "00000000-0000-7000-8000-0000000000e6"
	unattendedMemberToken = "fixture-unattended-member"
	// conformanceOperator names the host's operator in the journal.
	conformanceOperator = "conformance-operator"
	// decisionsKept bounds the tap: the newest decisions, as the local
	// authority keeps them.
	decisionsKept = 4096
)

// decisionTap keeps the newest decisions the core told this host.
type decisionTap struct {
	mu   sync.Mutex
	kept []authority.Decision
}

func (d *decisionTap) record(decision authority.Decision) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kept = append(d.kept, decision)
	if over := len(d.kept) - decisionsKept; over > 0 {
		d.kept = slices.Delete(d.kept, 0, over)
	}
}

// recorded reads the tap as the suite reads a host's journal of decisions.
func (d *decisionTap) recorded() []conformance.RecordedDecision {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]conformance.RecordedDecision, 0, len(d.kept))
	for _, decision := range d.kept {
		out = append(out, conformance.RecordedDecision{Kind: string(decision.Kind), Outcome: string(decision.Outcome), Organization: decision.Organization,
			Owner: decision.Owner, Synthetic: decision.Synthetic, WouldRefuse: decision.WouldRefuse})
	}
	return out
}

// unattendedHarness is what unattendedCases builds on: the harness's host.
type unattendedHarness struct {
	conn          grpc.ClientConnInterface
	signer        *solutionhost.InMemorySigner
	svc           *business.Service
	core          *authority.Service
	credential    func(name string) string
	installModule func(ctx context.Context, module string) error
}

func coreScope(kind string, actions ...string) *basev1.WorkScopeV1 {
	return &basev1.WorkScopeV1{ResourceKind: kind, Actions: actions}
}

// unattendedCases delivers the solution and the minter, installs both at
// Acme, configures the synthetic identity and declares the agent's tools, and
// answers the two cases.
func unattendedCases(t *testing.T, ctx context.Context, h unattendedHarness) (*conformance.SyntheticCase, *conformance.AgentBoundsCase) {
	t.Helper()
	const note, records = unattendedSolution + ".note", "example-records"
	// Each role also reaches example records at documents through the
	// solution's binding: what a hop made for the agent, or for the synthetic
	// identity, holds.
	deliverSolution(t, ctx, h.conn, h.signer, conformanceSolution{alias: unattendedSolution, generation: 1,
		ceilings: []*authorityv1.WorkScopeV1{wireScope(note, "read", "write")},
		roles: map[string][]*authorityv1.WorkScopeV1{
			domain.AdminRole:    {wireScope(note, "read", "write"), wireScope(records, "read", "write")},
			domain.UserRole:     {wireScope(note, "read"), wireScope(records, "read")},
			domain.SolutionRole: {wireScope(note, "read", "write"), wireScope(records, "read", "write")},
		},
		bindings: []solutionhost.AuthorityBinding{{ID: "documents", Audience: "documents", Operations: map[string][]string{"invoke": {records + ":read", records + ":write"}}}},
	})
	installation, err := installConformanceSolution(ctx, h.svc, h.core, unattendedSolution, "", conformanceAlex)
	require.NoError(t, err)
	require.Equal(t, domain.Active, installation.Status, "%s is installed at Acme", unattendedSolution)

	// The minter: a delivered module installed at the identity's
	// organization, through accounts' own install path.
	deliverModule(t, ctx, h.conn, h.signer, conformanceModule{alias: unattendedMinter, ceilings: []*authorityv1.WorkScopeV1{wireScope(unattendedMinter+".run", "read")}})
	require.NoError(t, h.installModule(ctx, unattendedMinter))
	minterInstallation, err := h.svc.ActiveOrPendingModuleInstallation(ctx, fixtureOrganization, unattendedMinter)
	require.NoError(t, err)
	require.NotNil(t, minterInstallation, "%s is installed at Acme", unattendedMinter)

	// The synthetic identity: tied to Acme, minted by the minter's workload
	// alone, and granted the solution's user role as anyone is. A real member
	// holds the same role: the suite's control.
	configured := domain.SyntheticIdentity{ID: unattendedIdentity, Organization: fixtureOrganization, Minters: []string{unattendedMinter}}
	require.NoError(t, h.svc.ConfigureSyntheticIdentityAsOperator(ctx, conformanceOperator, configured))
	for _, holder := range []string{unattendedIdentity, unattendedMember} {
		_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: installation.ID, Role: domain.UserRole, PersonID: holder})
		require.NoError(t, err, "grant %s the user role of %s", holder, unattendedSolution)
	}

	// The agent's tools: one reads its notes, one reads example records at
	// documents. Its role also writes both.
	reads := domain.AgentTool{Name: "read-notes", Audience: unattendedSolution, Scopes: []*basev1.WorkScopeV1{coreScope(note, "read")}}
	documents := domain.AgentTool{Name: "read-documents", Audience: "documents", Scopes: []*basev1.WorkScopeV1{coreScope(records, "read")}}
	require.NoError(t, h.svc.DeclareAgentToolsAsOperator(ctx, conformanceOperator, fixtureOrganization, unattendedSolution, []domain.AgentTool{reads, documents}))

	// Every decision the core tells this host, admitted checks included: the
	// audit journal deliberately records no admitted check, so the suite
	// reads them from the tap.
	tap := &decisionTap{}
	h.svc.SetAuthorityDecisionObserver(tap.record)
	t.Cleanup(func() { h.svc.SetAuthorityDecisionObserver(nil) })

	solutionCredential := h.credential(unattendedSolution)
	synthetic := &conformance.SyntheticCase{
		Identity: unattendedIdentity, Organization: fixtureOrganization, OtherOrganization: globexOrganization,
		Minter: h.credential(unattendedMinter), MinterModule: unattendedMinter, MinterInstallation: minterInstallation.GetId(),
		// documents is a composed workload the identity does not allowlist.
		Stranger:   h.credential("documents"),
		RealMember: unattendedMember, MemberToken: unattendedMemberToken,
		Audience: unattendedSolution, Kind: note, Action: "read",
		HopCredential: solutionCredential, HopBinding: "documents", HopAudience: "documents", HopKind: records,
		Remove: func() error {
			_, err := h.svc.RemoveSyntheticIdentityAsOperator(ctx, conformanceOperator, unattendedIdentity)
			return err
		},
		Restore:  func() error { return h.svc.ConfigureSyntheticIdentityAsOperator(ctx, conformanceOperator, configured) },
		Recorded: tap.recorded,
	}
	agent := &conformance.AgentBoundsCase{
		Installation: installation.ID, Credential: solutionCredential, Audience: unattendedSolution,
		Kind: note, Declared: "read", Undeclared: "write", Tool: reads.Name,
		HopBinding: "documents", HopAudience: "documents", HopKind: records, HopDeclared: "read", HopUndeclared: "write",
		// The declaration narrows to a tool that declares nothing there.
		Narrow: func() error {
			return h.svc.DeclareAgentToolsAsOperator(ctx, conformanceOperator, fixtureOrganization, unattendedSolution,
				[]domain.AgentTool{{Name: reads.Name, Audience: unattendedSolution}, documents})
		},
		// This host is deployed, never the local profile: the core refuses to
		// observe agent bounds here, and its refusal is what the suite is told.
		Observe: h.core.ObserveAgentBounds, LocalProfile: false,
		Recorded: tap.recorded,
	}
	return synthetic, agent
}
