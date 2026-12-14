package business

import (
	"context"
	"fmt"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/stretchr/testify/require"
)

// The observer is told every decision the core tells this host, admitted
// checks included, before the journal decides what of it to record; and the
// rows the journal does write for a synthetic identity are marked synthetic,
// the mint naming the module whose workload asked for it.
func TestADecisionForASyntheticIdentityIsToldToTheObserverAndMarkedInTheJournal(t *testing.T) {
	s, journal := decisionService(t)
	var told []authority.Decision
	s.SetAuthorityDecisionObserver(func(d authority.Decision) { told = append(told, d) })
	const identity = "synthetic:smoke"
	decisions := []authority.Decision{
		{Kind: authority.DecisionIssueSynthetic, Outcome: authority.Admitted, Synthetic: true, Minter: "evaluation",
			Organization: decisionOrg, Owner: identity, Actor: identity, Audience: "pages", Task: "task-1"},
		{Kind: authority.DecisionCheck, Outcome: authority.Admitted, Synthetic: true, Organization: decisionOrg, Owner: identity, Actor: identity, Audience: "pages"},
		{Kind: authority.DecisionIssueChild, Outcome: authority.Admitted, Synthetic: true, Organization: decisionOrg, Owner: identity, Actor: "pages", Audience: "records", Task: "task-1"},
		{Kind: authority.DecisionIssueSynthetic, Outcome: authority.Refused, Code: authority.CodeDenied, Reason: "records is not allowlisted to mint synthetic identity " + identity,
			Synthetic: true, Minter: "records", Organization: decisionOrg, Owner: identity, Actor: identity, Audience: "pages"},
		{Kind: authority.DecisionIssuePerson, Outcome: authority.Admitted, Organization: decisionOrg, Owner: decisionPerson, Actor: decisionPerson, Audience: "pages", Task: "task-2"},
	}
	for _, d := range decisions {
		require.NoError(t, s.tellAuthorityDecision(context.Background(), d))
	}
	require.Equal(t, decisions, told, "every decision, the admitted check included, in the order the core told them")

	require.Len(t, journal.entries, 4, "the admitted check is told to the observer and is no row of the journal")
	mint, hop, refusal, person := journal.entries[0], journal.entries[1], journal.entries[2], journal.entries[3]
	require.Equal(t, EventWorkContextTaskStarted, mint.EventType)
	require.Equal(t, map[string]any{"decision": "issue.synthetic", "audience": "pages", "actor": identity, "synthetic": true, "minter": "evaluation"}, mint.Payload)
	require.Empty(t, mint.ActorID, "a synthetic identity is nobody: its mint is recorded as the system's, the identity named in the payload")
	require.Equal(t, EventWorkContextChildSession, hop.EventType)
	require.Equal(t, true, hop.Payload["synthetic"])
	require.NotContains(t, hop.Payload, "minter")
	require.Equal(t, EventAuthorityDecisionRefused, refusal.EventType)
	require.Equal(t, true, refusal.Payload["synthetic"])
	require.Equal(t, "records", refusal.Payload["minter"])
	require.Empty(t, refusal.ActorID)
	require.NotContains(t, person.Payload, "synthetic", "a person's row carries no mark")
	for _, entry := range journal.entries {
		require.NoError(t, ValidatePayload(entry.EventType, entry.Payload))
	}

	s.SetAuthorityDecisionObserver(nil)
	require.NoError(t, s.tellAuthorityDecision(context.Background(), decisions[1]))
	require.Len(t, told, len(decisions), "no observer, nobody told")
}

// unattendedRecords is an UnattendedStore over the core's in-memory store:
// the declarations by "<organization>/<target>".
type unattendedRecords struct {
	core       *memstore.Store
	identities map[string]domain.SyntheticIdentity
	tools      map[string][]domain.AgentTool
	targets    map[string][]string
}

func (u *unattendedRecords) ReadUnattended(ctx context.Context, fn func(authority.Tx, UnattendedTx) error) error {
	return u.core.Read(ctx, func(tx authority.Tx) error { return fn(tx, u) })
}

func (u *unattendedRecords) WriteUnattended(ctx context.Context, fn func(authority.Tx, UnattendedTx) error) error {
	return u.core.Write(ctx, func(tx authority.Tx) error { return fn(tx, u) })
}

func (u *unattendedRecords) SyntheticIdentity(id string) (domain.SyntheticIdentity, error) {
	identity, ok := u.identities[id]
	if !ok {
		return domain.SyntheticIdentity{}, fmt.Errorf("synthetic identity %q: %w", id, domain.ErrNotFound)
	}
	return identity, nil
}
func (u *unattendedRecords) PutSyntheticIdentity(i domain.SyntheticIdentity) error {
	u.identities[i.ID] = i
	return nil
}
func (u *unattendedRecords) DeleteSyntheticIdentity(id string) (bool, error) {
	_, ok := u.identities[id]
	delete(u.identities, id)
	return ok, nil
}
func (u *unattendedRecords) AgentTools(organization, target string) ([]domain.AgentTool, bool, error) {
	tools, ok := u.tools[organization+"/"+target]
	return tools, ok, nil
}
func (u *unattendedRecords) AgentToolTargets(organization string) ([]string, error) {
	return u.targets[organization], nil
}
func (u *unattendedRecords) PutAgentTools(organization, target string, tools []domain.AgentTool) error {
	u.tools[organization+"/"+target] = tools
	u.targets[organization] = append(u.targets[organization], target)
	return nil
}
func (u *unattendedRecords) DeleteAgentTools(organization, target string) (bool, error) {
	_, ok := u.tools[organization+"/"+target]
	delete(u.tools, organization+"/"+target)
	return ok, nil
}

// An agent is the installation its principal names, bounded by the
// declaration kept for its organization and its solution. One with no
// declaration is unbounded by tools, unless its organization keeps a
// declaration that bounds no agent now: it is then refused, never left
// unbounded, and an agent of another organization is untouched.
func TestAnAgentsToolsAreItsInstallationsDeclarationAndADeclarationThatBoundsNoAgentRefuses(t *testing.T) {
	ctx := context.Background()
	core := memstore.New()
	records := &unattendedRecords{core: core, identities: map[string]domain.SyntheticIdentity{}, tools: map[string][]domain.AgentTool{}, targets: map[string][]string{}}
	for _, org := range []string{"acme", "globex"} {
		core.PutOrganization(domain.Organization{ID: org, Name: org})
	}
	require.NoError(t, core.Write(ctx, func(tx authority.Tx) error {
		for _, solution := range []string{"notes", "ledger"} {
			if err := tx.PutModule(domain.Module{Name: solution, Principal: solution, Kind: domain.KindSolution, Generation: 1}); err != nil {
				return err
			}
		}
		for _, inst := range []domain.Installation{
			{ID: "acme-notes", Organization: "acme", Target: "notes", Status: domain.Active, PrincipalID: "agent-acme-notes"},
			{ID: "acme-ledger", Organization: "acme", Target: "ledger", Status: domain.Active, PrincipalID: "agent-acme-ledger"},
			{ID: "globex-notes", Organization: "globex", Target: "notes", Status: domain.Active, PrincipalID: "agent-globex-notes"},
		} {
			if err := tx.PutInstallation(inst); err != nil {
				return err
			}
		}
		return nil
	}))
	source := unattendedSource{store: records}
	reads := domain.AgentTool{Name: "read-notes", Audience: "notes", Scopes: []*basev1.WorkScopeV1{{ResourceKind: "notes.note", Actions: []string{"read"}}}}

	tools, declared, err := source.AgentTools(ctx, "agent-acme-notes")
	require.NoError(t, err)
	require.False(t, declared, "no declaration is kept: the agent is bounded by its role alone")
	require.Empty(t, tools)
	_, declared, err = source.AgentTools(ctx, "no-such-principal")
	require.NoError(t, err)
	require.False(t, declared, "a principal that is no installation has no declaration")

	require.NoError(t, records.PutAgentTools("acme", "notes", []domain.AgentTool{reads}))
	tools, declared, err = source.AgentTools(ctx, "agent-acme-notes")
	require.NoError(t, err)
	require.True(t, declared)
	require.Equal(t, []domain.AgentTool{reads}, tools)
	_, declared, err = source.AgentTools(ctx, "agent-acme-ledger")
	require.NoError(t, err)
	require.False(t, declared, "another agent's declaration, which bounds that agent, leaves this one as it was")

	// A declaration of nothing is a declaration.
	require.NoError(t, records.PutAgentTools("acme", "ledger", nil))
	tools, declared, err = source.AgentTools(ctx, "agent-acme-ledger")
	require.NoError(t, err)
	require.True(t, declared)
	require.Empty(t, tools)
	_, err = records.DeleteAgentTools("acme", "ledger")
	require.NoError(t, err)

	// A declaration kept for a solution Acme no longer holds installed bounds
	// no agent: every agent of Acme with no declaration of its own is refused.
	require.NoError(t, records.PutAgentTools("acme", "withdrawn", []domain.AgentTool{reads}))
	_, _, err = source.AgentTools(ctx, "agent-acme-ledger")
	code, refused := domain.CodeOf(err)
	require.True(t, refused, "%v", err)
	require.Equal(t, domain.Denied, code)
	require.ErrorContains(t, err, `withdrawn: "withdrawn" is no composed solution`)
	_, declared, err = source.AgentTools(ctx, "agent-acme-notes")
	require.NoError(t, err)
	require.True(t, declared, "an agent with a declaration of its own is bounded by it")
	_, declared, err = source.AgentTools(ctx, "agent-globex-notes")
	require.NoError(t, err)
	require.False(t, declared, "Globex keeps no such declaration")
}
