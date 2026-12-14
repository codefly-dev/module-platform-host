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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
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
	// all is every decision told, none dropped: the enforcement cases count
	// the decisions one ask left by position (decisionTap.all).
	all []conformance.DecisionRecord
}

func (d *decisionTap) record(decision authority.Decision) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kept = append(d.kept, decision)
	d.all = append(d.all, conformance.DecisionRecord{ID: decision.ID, Kind: string(decision.Kind), Outcome: string(decision.Outcome),
		Code: decision.Code, Reason: decision.Reason, Audience: decision.Audience, Method: decision.Method, Owner: decision.Owner, Advisory: decision.Advisory,
		Actor: decision.Actor, Delegation: decision.Delegation, Binding: decision.Binding})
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
	// tap is told every decision of the core; the harness reads it for the
	// enforcement cases too. nil: unattendedCases makes its own.
	tap *decisionTap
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
	tap := h.tap
	if tap == nil {
		tap = &decisionTap{}
	}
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

// testHostUnattended holds, beyond the suite, what this host adds to
// unattended work: the journal's rows for a synthetic identity carry the
// mark, and what a minter minted ends when the minter is withdrawn, which the
// suite proves of a suspension alone.
func testHostUnattended(t *testing.T, ctx context.Context, h unattendedHarness, store *infra.PostgresStore) {
	t.Run("a synthetic mint is a marked row of the journal, and ends with its minter's withdrawal", func(t *testing.T) {
		const identity, minter = "synthetic:conformance-withdrawn", "conformance-minter-leaving"
		client := authorityv1.NewAuthorityServiceClient(h.conn)
		deliverModule(t, ctx, h.conn, h.signer, conformanceModule{alias: minter, ceilings: []*authorityv1.WorkScopeV1{wireScope(minter+".run", "read")}})
		require.NoError(t, h.installModule(ctx, minter))
		require.NoError(t, h.svc.ConfigureSyntheticIdentityAsOperator(ctx, conformanceOperator, domain.SyntheticIdentity{ID: identity, Organization: fixtureOrganization, Minters: []string{minter}}))
		t.Cleanup(func() { _, _ = h.svc.RemoveSyntheticIdentityAsOperator(ctx, conformanceOperator, identity) })
		_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: authority.StableInstallationID(fixtureOrganization, unattendedSolution),
			Role: domain.UserRole, PersonID: identity})
		require.NoError(t, err)
		mint := func(credential string) (*authorityv1.IssueResponse, error) {
			return client.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Synthetic{Synthetic: &authorityv1.SyntheticIdentityRef{IdentityId: identity}},
				Actor: &authorityv1.WorkloadCredential{Credential: credential}, Audience: unattendedSolution})
		}
		rows := func(event business.EventType, where string, args ...any) int {
			t.Helper()
			var count int
			require.NoError(t, store.WithControlPlane(ctx, func(ctx context.Context) error {
				return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE event_type = $1 AND payload->>'synthetic' = 'true' AND `+where,
					append([]any{string(event)}, args...)...).Scan(&count)
			}))
			return count
		}
		issued, err := mint(h.credential(minter))
		require.NoError(t, err)
		require.True(t, issued.GetSynthetic())
		require.Equal(t, identity, issued.GetContext().GetOwnerPrincipalId())
		require.Equal(t, 1, rows(business.EventWorkContextTaskStarted, `payload->>'actor' = $2 AND payload->>'minter' = $3 AND actor_id IS NULL AND org_id = $4`, identity, minter, fixtureOrganization),
			"the mint is one row of Acme's journal, recorded as nobody's, marked synthetic and naming its minter")
		_, err = mint(h.credential("documents"))
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.Equal(t, 1, rows(business.EventAuthorityDecisionRefused, `payload->>'owner' = $2 AND payload->>'minter' = 'documents'`, identity),
			"the refused mint is a marked row too, naming the workload that asked")
		checked, err := client.Check(ctx, &authorityv1.CheckRequest{Token: issued.GetToken(), Audience: unattendedSolution})
		require.NoError(t, err)
		require.True(t, checked.GetSynthetic())

		// The minter is withdrawn: nothing could suspend it any more, so what
		// it minted is refused at its next check, and it mints nothing.
		withdrawModule(t, ctx, h.conn, h.signer, minter, 2)
		_, err = client.Check(ctx, &authorityv1.CheckRequest{Token: issued.GetToken(), Audience: unattendedSolution})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		require.Contains(t, status.Convert(err).Message(), minter+" mints no synthetic identity at "+fixtureOrganization)
		_, err = mint(h.credential(minter))
		require.Error(t, err, "a withdrawn minter mints nothing")
	})
}
