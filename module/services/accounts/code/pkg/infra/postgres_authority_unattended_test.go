//go:build !pure

package infra_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
)

// An id that is no UUID names nobody in this store: a synthetic identity's
// id, an empty one, or anything else. Every read the core hands such an id
// answers not found, or the empty answer, never a parse or a cast error: the
// core reads the host's store under no overlay to prove an id in the reserved
// namespace is held by no other principal, and a store that failed there
// would fail every mint.
func TestTheAuthorityCoreStoreAnswersAnIdThatIsNoUUIDAsNobody(t *testing.T) {
	owner := seedUser(t)
	org := seedOrg(t, owner)
	for _, id := range []string{"synthetic:conformance-smoke", "synthetic:", "", "not-a-uuid", "synthetic:" + uuid.NewString(), "' OR 1=1 --"} {
		t.Run("id "+id, func(t *testing.T) {
			require.NoError(t, testStore.AuthorityCore().Read(testCtx, func(tx authority.Tx) error {
				for what, read := range map[string]func() error{
					"Person":                  func() error { _, err := tx.Person(id); return err },
					"Member":                  func() error { _, err := tx.Member(org, id); return err },
					"Member of it":            func() error { _, err := tx.Member(id, owner); return err },
					"Organization":            func() error { _, err := tx.Organization(id); return err },
					"Module":                  func() error { _, err := tx.Module(id); return err },
					"ModuleNamed":             func() error { _, err := tx.ModuleNamed(id); return err },
					"Installation":            func() error { _, err := tx.Installation(id); return err },
					"InstallationByPrincipal": func() error { _, err := tx.InstallationByPrincipal(id); return err },
					"Client":                  func() error { _, err := tx.Client(id); return err },
					"Delegation":              func() error { _, err := tx.Delegation(id); return err },
					"Tombstone":               func() error { _, err := tx.Tombstone(id); return err },
					"TombstoneByPrincipal":    func() error { _, err := tx.TombstoneByPrincipal(id); return err },
					"RoleView":                func() error { _, err := tx.RoleView(id); return err },
					"AuthorizationRevision":   func() error { _, err := tx.AuthorizationRevision(id); return err },
					"SyntheticIdentity":       func() error { _, err := tx.(business.UnattendedTx).SyntheticIdentity(id); return err },
				} {
					require.ErrorIs(t, read(), domain.ErrNotFound, "%s(%q)", what, id)
				}
				grants, err := tx.RoleGrants(id)
				require.NoError(t, err)
				require.Empty(t, grants)
				people, err := tx.People(id)
				require.NoError(t, err)
				require.Empty(t, people)
				installations, err := tx.Installations(id)
				require.NoError(t, err)
				if id != "" {
					// An empty organization lists every one: no answer about this id.
					require.Empty(t, installations)
				}
				exists, err := tx.TeamExists(org, id)
				require.NoError(t, err)
				require.False(t, exists)
				exists, err = tx.TeamExists(id, id)
				require.NoError(t, err)
				require.False(t, exists)
				epoch, err := tx.PersonEpoch(id)
				require.NoError(t, err)
				require.Equal(t, uint64(1), epoch, "an id nothing bumped holds the first epoch")
				grantEpoch, err := tx.GrantEpoch(id, id)
				require.NoError(t, err)
				require.Zero(t, grantEpoch)
				revision, err := tx.OwnerAwareRevision(id)
				require.NoError(t, err)
				require.Zero(t, revision)
				tools, declared, err := tx.(business.UnattendedTx).AgentTools(id, id)
				require.NoError(t, err)
				require.False(t, declared)
				require.Empty(t, tools)
				return nil
			}))
		})
	}
}

// failingRecord is the durable audit emitter, refusing one event type while
// fail is set: a record that cannot be written.
type failingRecord struct {
	business.TxAuditEmitter
	event business.EventType
	fail  *bool
}

func (f failingRecord) EmitTx(ctx context.Context, entry business.AuditEntry) error {
	if *f.fail && entry.EventType == f.event {
		return errors.New("the audit journal refused the record")
	}
	return f.TxAuditEmitter.EmitTx(ctx, entry)
}

// startedHost is accounts started over the test store: a business service of
// its own and the authority core it builds, as a host start builds them. Its
// boot reconciliation waits for a registry pass these tests never run, so it
// touches nothing of the other tests' records.
func startedHost(t *testing.T, emitter business.AuditEmitter) (*business.Service, *authority.Service) {
	t.Helper()
	svc, err := business.NewService(testStore)
	require.NoError(t, err)
	svc.SetAuditEmitter(emitter)
	svc.SetModuleCapabilities(testStore, nil, nil)
	svc.SetModuleRegistryPassTrigger(func() {})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, svc.ConfigureAuthorityCore(testCtx, "https://accounts.example.test", "unattended-test", key))
	core, err := svc.AuthorityCore()
	require.NoError(t, err)
	return svc, core
}

// configuredAt answers whether the core reads id as a configured synthetic
// identity: a mint by a workload it does not allowlist is refused for that
// reason when it is configured, and as no configured identity when it is not.
func configuredAt(t *testing.T, core *authority.Service, id string) bool {
	t.Helper()
	_, err := core.IssueForSynthetic(testCtx, authority.Workload{Module: "no-such-minter"}, id, authority.IssueRequest{Audience: "no-such-audience"})
	code, refused := domain.CodeOf(err)
	require.True(t, refused && code == domain.Denied, "a mint by a workload that is not allowlisted is refused: %v", err)
	if strings.Contains(err.Error(), "is not a configured synthetic identity") {
		return false
	}
	require.ErrorContains(t, err, "not allowlisted to mint synthetic identity "+id)
	return true
}

// A synthetic identity is a row of this host's store. Removing it deletes the
// row and ends every role granted to it in one transaction: a removal whose
// record cannot be written removes neither, and one that commits leaves no
// grant behind for an identity configured again under the id. It is still
// removed, and still holds nothing, on a host started again over the same
// database.
func TestASyntheticIdentityIsRemovedWithItsGrantsInOneTransactionAndStaysRemovedAfterARestart(t *testing.T) {
	owner := seedUser(t)
	org := seedOrg(t, owner)
	durable, err := business.NewDurableAuditEmitter(testStore, testStore)
	require.NoError(t, err)
	t.Cleanup(durable.Close)
	failing := false
	svc, core := startedHost(t, failingRecord{TxAuditEmitter: durable, event: business.EventAuthoritySyntheticIdentityRemoved, fail: &failing})
	const operator = "store-test-operator"
	id := "synthetic:restart-" + uuid.NewString()[:8]
	store := testStore.AuthorityCore()
	grants := func(t *testing.T, installations ...string) []domain.RoleGrant {
		t.Helper()
		var out []domain.RoleGrant
		require.NoError(t, store.Read(testCtx, func(tx authority.Tx) error {
			for _, inst := range installations {
				held, err := tx.RoleGrants(inst)
				if err != nil {
					return err
				}
				out = append(out, held...)
			}
			return nil
		}))
		return out
	}
	revokes := func(installations ...string) int {
		n := 0
		for _, inst := range installations {
			n += countAuditEvents(t, string(business.EventAuthorityRoleRevoked), inst)
		}
		return n
	}

	// What is no synthetic identity is refused, and nothing is kept for it.
	for name, refused := range map[string]domain.SyntheticIdentity{
		"an id outside the reserved namespace":    {ID: "conformance-smoke", Organization: org, Minters: []string{"evaluation"}},
		"a person's id":                           {ID: owner, Organization: org, Minters: []string{"evaluation"}},
		"the bare prefix":                         {ID: authority.SyntheticPrefix, Organization: org, Minters: []string{"evaluation"}},
		"no minter":                               {ID: id, Organization: org},
		"an empty minter":                         {ID: id, Organization: org, Minters: []string{""}},
		"an organization this host does not hold": {ID: id, Organization: uuid.NewString(), Minters: []string{"evaluation"}},
	} {
		err := svc.ConfigureSyntheticIdentityAsOperator(testCtx, operator, refused)
		_, isRefusal := domain.CodeOf(err)
		require.True(t, isRefusal, "%s: %v", name, err)
	}
	require.Error(t, svc.ConfigureSyntheticIdentityAsOperator(testCtx, " ", domain.SyntheticIdentity{ID: id, Organization: org, Minters: []string{"evaluation"}}), "an act of the operator names the operator")
	require.False(t, configuredAt(t, core, id))
	require.Zero(t, countAuditEvents(t, string(business.EventAuthoritySyntheticIdentityConfigured), id))

	// Two installations of the organization, and a role the identity may be
	// granted on each only once it is configured.
	first, second := uuid.NewString(), uuid.NewString()
	require.NoError(t, store.Write(testCtx, func(tx authority.Tx) error {
		for _, inst := range []string{first, second} {
			if err := tx.PutInstallation(domain.Installation{ID: inst, Organization: org, Target: "unattended-" + inst[:8], Status: domain.Active, Revision: 1,
				AgentRole: domain.SolutionRole, PrincipalID: uuid.NewString(), InstalledBy: owner}); err != nil {
				return err
			}
		}
		return nil
	}))
	grant := func() error {
		return store.Write(testCtx, func(tx authority.Tx) error {
			if err := tx.PutRoleGrant(domain.RoleGrant{InstallationID: first, Role: domain.UserRole, PersonID: id}); err != nil {
				return err
			}
			return tx.PutRoleGrant(domain.RoleGrant{InstallationID: second, Role: domain.AdminRole, PersonID: id})
		})
	}
	err = grant()
	_, isRefusal := domain.CodeOf(err)
	require.True(t, isRefusal, "a role is granted to no id of the reserved namespace that nothing configures: %v", err)
	require.Empty(t, grants(t, first, second))

	configured := domain.SyntheticIdentity{ID: id, Organization: org, Minters: []string{"evaluation", "smoke"}}
	require.NoError(t, svc.ConfigureSyntheticIdentityAsOperator(testCtx, operator, configured))
	require.True(t, configuredAt(t, core, id))
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthoritySyntheticIdentityConfigured), id))
	require.NoError(t, store.Read(testCtx, func(tx authority.Tx) error {
		kept, err := tx.(business.UnattendedTx).SyntheticIdentity(id)
		require.NoError(t, err)
		require.Equal(t, configured, kept, "the identity reads back as configured")
		return nil
	}))
	other := seedOrg(t, owner)
	err = svc.ConfigureSyntheticIdentityAsOperator(testCtx, operator, domain.SyntheticIdentity{ID: id, Organization: other, Minters: []string{"evaluation"}})
	require.ErrorContains(t, err, "is tied to organization "+org, "an identity is never moved to another organization")
	require.NoError(t, grant())
	require.Len(t, grants(t, first, second), 2)

	// A removal whose record cannot be written removes nothing: the row, the
	// grants and the revokes the core journalled for them are one transaction.
	failing = true
	_, err = svc.RemoveSyntheticIdentityAsOperator(testCtx, operator, id)
	require.ErrorContains(t, err, "the audit journal refused the record")
	require.True(t, configuredAt(t, core, id), "the identity is still configured")
	require.Len(t, grants(t, first, second), 2, "its grants stand")
	require.Zero(t, revokes(first, second), "no revoke is journalled for a removal that did not commit")
	require.Zero(t, countAuditEvents(t, string(business.EventAuthoritySyntheticIdentityRemoved), id))

	// The removal: the row and both grants, with their records, together.
	failing = false
	purged, err := svc.RemoveSyntheticIdentityAsOperator(testCtx, operator, id)
	require.NoError(t, err)
	require.Equal(t, 2, purged)
	require.False(t, configuredAt(t, core, id))
	require.Empty(t, grants(t, first, second))
	require.Equal(t, 2, revokes(first, second), "each grant's end is journalled as a revoke, by the core, in the removal's transaction")
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthoritySyntheticIdentityRemoved), id))
	// Removing it again changes and records nothing.
	purged, err = svc.RemoveSyntheticIdentityAsOperator(testCtx, operator, id)
	require.NoError(t, err)
	require.Zero(t, purged)
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthoritySyntheticIdentityRemoved), id))

	// A host started again over the same database: the identity is still
	// removed, and configured again under its id it holds nothing.
	restarted, restartedCore := startedHost(t, durable)
	require.False(t, configuredAt(t, restartedCore, id), "the removal is a deleted row: no start configures the identity again")
	require.NoError(t, restarted.ConfigureSyntheticIdentityAsOperator(testCtx, operator, configured))
	require.True(t, configuredAt(t, restartedCore, id))
	require.Empty(t, grants(t, first, second), "what it was granted before does not come back with it")

	// And a configured identity is configured on the next start too.
	_, again := startedHost(t, durable)
	require.True(t, configuredAt(t, again, id), "the configuration is a row: it survives a restart")
	_, err = restarted.RemoveSyntheticIdentityAsOperator(testCtx, operator, id)
	require.NoError(t, err)
}

// An agent's tool declaration is a row of this host's store, kept for an
// organization's installation of a composed solution and nothing else: it
// reads back as declared, a declaration of no tool is a declaration, and one
// that would bound no agent is refused, never kept.
func TestAnAgentsToolDeclarationIsKeptForAnInstalledSolutionAlone(t *testing.T) {
	owner := seedUser(t)
	org := seedOrg(t, owner)
	durable, err := business.NewDurableAuditEmitter(testStore, testStore)
	require.NoError(t, err)
	t.Cleanup(durable.Close)
	svc, _ := startedHost(t, durable)
	const operator = "store-test-operator"
	store := testStore.AuthorityCore()
	solution, module, absent := "unattended-solution-"+uuid.NewString()[:8], "unattended-module-"+uuid.NewString()[:8], "unattended-absent-"+uuid.NewString()[:8]
	uninstalled := "unattended-uninstalled-" + uuid.NewString()[:8]
	require.NoError(t, store.Write(testCtx, func(tx authority.Tx) error {
		for name, kind := range map[string]string{solution: domain.KindSolution, uninstalled: domain.KindSolution, module: domain.KindModule} {
			if err := tx.PutModule(domain.Module{Name: name, Principal: name, Kind: kind, Generation: 1}); err != nil {
				return err
			}
		}
		return tx.PutInstallation(domain.Installation{ID: uuid.NewString(), Organization: org, Target: solution, Status: domain.Active, Revision: 1,
			AgentRole: domain.SolutionRole, PrincipalID: uuid.NewString(), InstalledBy: owner})
	}))
	t.Cleanup(func() {
		_ = store.Write(testCtx, func(tx authority.Tx) error {
			for _, name := range []string{solution, uninstalled, module} {
				if err := tx.DeleteModule(name); err != nil {
					return err
				}
			}
			return nil
		})
	})
	reads := domain.AgentTool{Name: "read-notes", Audience: solution, Scopes: []*basev1.WorkScopeV1{{ResourceKind: solution + ".note", Actions: []string{"read"}}}}
	elsewhere := domain.AgentTool{Name: "read-documents", Audience: "documents", Scopes: []*basev1.WorkScopeV1{{ResourceKind: "example-records", Actions: []string{"read", "write"}}}}
	kept := func(t *testing.T, target string) ([]domain.AgentTool, bool) {
		t.Helper()
		var tools []domain.AgentTool
		var declared bool
		require.NoError(t, store.Read(testCtx, func(tx authority.Tx) (err error) {
			tools, declared, err = tx.(business.UnattendedTx).AgentTools(org, target)
			return err
		}))
		return tools, declared
	}

	for name, target := range map[string]string{"a module": module, "a solution that is not installed there": uninstalled, "a target nothing composes": absent} {
		err := svc.DeclareAgentToolsAsOperator(testCtx, operator, org, target, []domain.AgentTool{reads})
		_, isRefusal := domain.CodeOf(err)
		require.True(t, isRefusal, "%s: %v", name, err)
		require.ErrorContains(t, err, "bounds no agent", name)
		_, declared := kept(t, target)
		require.False(t, declared, name)
	}
	err = svc.DeclareAgentToolsAsOperator(testCtx, operator, uuid.NewString(), solution, []domain.AgentTool{reads})
	require.ErrorContains(t, err, "unknown organization")
	err = svc.DeclareAgentToolsAsOperator(testCtx, operator, org, solution, []domain.AgentTool{{Name: "nameless audience"}})
	require.ErrorContains(t, err, "a tool names itself and the audience it is held at")

	_, declared := kept(t, solution)
	require.False(t, declared, "no declaration is kept until one is stated")
	require.NoError(t, svc.DeclareAgentToolsAsOperator(testCtx, operator, org, solution, []domain.AgentTool{reads, elsewhere}))
	tools, declared := kept(t, solution)
	require.True(t, declared)
	require.Len(t, tools, 2)
	for i, want := range []domain.AgentTool{reads, elsewhere} {
		require.Equal(t, want.Name, tools[i].Name)
		require.Equal(t, want.Audience, tools[i].Audience)
		require.Len(t, tools[i].Scopes, 1)
		require.Equal(t, want.Scopes[0].GetResourceKind(), tools[i].Scopes[0].GetResourceKind())
		require.Equal(t, want.Scopes[0].GetActions(), tools[i].Scopes[0].GetActions())
	}
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthorityAgentToolsDeclared), solution))

	// The whole set is replaced; a declaration of nothing is a declaration.
	require.NoError(t, svc.DeclareAgentToolsAsOperator(testCtx, operator, org, solution, nil))
	tools, declared = kept(t, solution)
	require.True(t, declared, "a declaration of no tool is kept as one")
	require.Empty(t, tools)

	require.NoError(t, svc.WithdrawAgentToolsAsOperator(testCtx, operator, org, solution))
	_, declared = kept(t, solution)
	require.False(t, declared)
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthorityAgentToolsWithdrawn), solution))
	require.NoError(t, svc.WithdrawAgentToolsAsOperator(testCtx, operator, org, solution), "withdrawing what is not kept changes nothing")
	require.Equal(t, 1, countAuditEvents(t, string(business.EventAuthorityAgentToolsWithdrawn), solution))
}
