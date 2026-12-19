//go:build hostedapps && !pure

package infra_test

import (
	"context"
	"errors"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/storetest"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"accounts/pkg/infra"
)

func seedAppPolicy(t *testing.T) domain.AppPolicy {
	t.Helper()
	org, person, team := uuid.NewString(), uuid.NewString(), uuid.NewString()
	seedAuthorityIdentity(t, storetest.Identity{
		Organizations: []domain.Organization{{ID: org, Name: "Example " + org[:8]}},
		Members:       []storetest.Member{{Organization: org, Person: person, Teams: []string{team}}},
	})
	inst := domain.Installation{ID: "install-" + org, Organization: org, Target: "example", Revision: 1,
		Status: domain.Active, InstalledBy: person, PrincipalID: uuid.NewString()}
	require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error {
		return tx.PutInstallation(inst)
	}))
	return domain.AppPolicy{Organization: org, InstallationID: inst.ID, Target: inst.Target,
		Generation: 3, Digest: "sha256:example", Revision: inst.Revision,
		Apps: []solutionhost.SolutionApp{{Solution: inst.Target, Name: "reader", Title: "Reader", Actions: []solutionhost.AppAction{
			{Label: "Read", Operation: "item.read", Call: &solutionhost.AppCall{
				Audience: "example-store", Binding: "read", Procedure: "/example.Store/GetItem", Input: "empty", Scopes: []string{"item:read"}}},
			{Label: "Unavailable", Operation: "item.edit"},
		}}},
		Grants: []domain.AppGrant{
			{App: "reader", Team: team, Role: domain.UserRole},
			{App: "reader", Team: team, Role: domain.AdminRole},
		},
		Suspended: []string{"reader"}}
}

func putAppPolicy(p domain.AppPolicy) error {
	return testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error {
		return tx.(authority.AppTx).PutAppPolicy(p)
	})
}

func readAppPolicy(t *testing.T, store authority.Store, key domain.AppPolicy) domain.AppPolicy {
	t.Helper()
	var got domain.AppPolicy
	require.NoError(t, store.Read(testCtx, func(tx authority.Tx) error {
		var err error
		got, err = tx.(authority.AppTx).AppPolicy(key.Organization, key.InstallationID)
		return err
	}))
	return got
}

func TestAuthorityAppPolicyPersistence(t *testing.T) {
	p := seedAppPolicy(t)
	store := testStore.AuthorityCore()
	require.NoError(t, store.Read(testCtx, func(tx authority.Tx) error {
		apps, ok := tx.(authority.AppTx)
		require.True(t, ok, "the hosted transaction must expose app policy storage")
		_, err := apps.AppPolicy(p.Organization, p.InstallationID)
		require.ErrorIs(t, err, domain.ErrNotFound)
		require.Error(t, apps.PutAppPolicy(p))
		require.Error(t, apps.DeleteAppPolicy(p.Organization, p.InstallationID))
		return nil
	}))
	require.NoError(t, putAppPolicy(p))
	reopened, err := infra.NewPostgresStore(testCtx)
	require.NoError(t, err)
	defer reopened.Close()
	require.Equal(t, p, readAppPolicy(t, reopened.AuthorityCore(), p))

	revoked := p
	revoked.Revision++
	revoked.Grants = revoked.Grants[1:]
	revoked.Suspended = nil
	writeRevocation := func(tx authority.Tx) error {
		inst, err := tx.Installation(p.InstallationID)
		if err != nil {
			return err
		}
		inst.Revision++
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		return tx.(authority.AppTx).PutAppPolicy(revoked)
	}
	abort := errors.New("journal write failed")
	require.ErrorIs(t, store.Write(testCtx, func(tx authority.Tx) error {
		require.NoError(t, writeRevocation(tx))
		return abort
	}), abort)
	require.Equal(t, p, readAppPolicy(t, store, p))
	// Keep one decision's snapshot open while another connection commits
	// the revocation. The next decision must see the new grants and seal
	// together, while the in-progress read must still see the original pair.
	require.NoError(t, reopened.AuthorityCore().Read(testCtx, func(tx authority.Tx) error {
		checkOriginal := func() {
			t.Helper()
			inst, err := tx.Installation(p.InstallationID)
			require.NoError(t, err)
			require.Equal(t, p.Revision, inst.Revision)
			policy, err := tx.(authority.AppTx).AppPolicy(p.Organization, p.InstallationID)
			require.NoError(t, err)
			require.Equal(t, p, policy)
		}
		checkOriginal()
		require.NoError(t, store.Write(testCtx, writeRevocation))
		require.Equal(t, revoked, readAppPolicy(t, store, p))
		checkOriginal()
		return nil
	}))
	require.ErrorIs(t, putAppPolicy(p), authority.ErrConflict)
	require.Equal(t, revoked, readAppPolicy(t, reopened.AuthorityCore(), p))
	require.NoError(t, store.Read(testCtx, func(tx authority.Tx) error {
		inst, err := tx.Installation(p.InstallationID)
		require.NoError(t, err)
		require.Equal(t, revoked.Revision, inst.Revision)
		grants, err := tx.RoleGrants(p.InstallationID)
		require.Empty(t, grants)
		return err
	}))
}

func TestAuthorityAppPolicyTeamDeletion(t *testing.T) {
	p := seedAppPolicy(t)
	keep := domain.AppGrant{App: "reader", Team: seedCatalogueTeam(t, p.Organization, "Other"), Role: domain.UserRole}
	p.Grants = append(p.Grants, keep)
	require.NoError(t, putAppPolicy(p))
	require.NoError(t, testStore.WithOrgTx(testCtx, p.Organization, func(ctx context.Context) error {
		return testStore.DeleteTeam(ctx, p.Grants[0].Team)
	}))
	// The same team ID coming back cannot restore either of its old roles.
	seedAuthorityIdentity(t, storetest.Identity{Teams: []storetest.Team{{Organization: p.Organization, ID: p.Grants[0].Team}}})
	got := readAppPolicy(t, testStore.AuthorityCore(), p)
	require.Equal(t, []domain.AppGrant{keep}, got.Grants)
	require.Equal(t, p.Revision+1, got.Revision)
	require.Equal(t, p.Suspended, got.Suspended)
	require.ErrorIs(t, putAppPolicy(p), authority.ErrConflict)
}

func TestAuthorityAppPolicyTenantAndGrantKeys(t *testing.T) {
	a, b := seedAppPolicy(t), seedAppPolicy(t)
	require.NoError(t, putAppPolicy(a))
	store := testStore.AuthorityCore()
	require.NoError(t, store.Write(testCtx, func(tx authority.Tx) error {
		apps := tx.(authority.AppTx)
		for _, org := range []string{b.Organization, "", "missing"} {
			_, err := apps.AppPolicy(org, a.InstallationID)
			require.ErrorIs(t, err, domain.ErrNotFound)
		}
		return apps.DeleteAppPolicy(b.Organization, a.InstallationID)
	}))
	require.Equal(t, a, readAppPolicy(t, store, a))

	other := b
	other.Organization = a.Organization
	other.Grants = a.Grants
	require.ErrorIs(t, putAppPolicy(other), authority.ErrConflict)
	wrongTarget := b
	wrongTarget.Target = "other"
	require.ErrorIs(t, putAppPolicy(wrongTarget), authority.ErrConflict)
	foreign := b
	foreign.Grants = a.Grants
	require.Error(t, putAppPolicy(foreign))
	duplicate := b
	duplicate.Grants = append(duplicate.Grants, b.Grants[0])
	require.Error(t, putAppPolicy(duplicate))
	require.NoError(t, putAppPolicy(b), "failed replacements must roll back the revision")
	require.Equal(t, b, readAppPolicy(t, store, b))

	require.ErrorContains(t, store.Write(testCtx, func(tx authority.Tx) error {
		return tx.(authority.AppTx).DeleteAppPolicy(a.Organization, a.InstallationID)
	}), "Uninstall before removing app protection")
	require.Equal(t, a, readAppPolicy(t, store, a))
	require.ErrorIs(t, putAppPolicy(a), authority.ErrConflict, "deletion cannot release a revision")
	require.Equal(t, b, readAppPolicy(t, store, b))
}

func TestAuthorityAppPolicyCAS(t *testing.T) {
	p := seedAppPolicy(t)
	other := p
	other.Grants = nil
	result := make(chan error, 2)
	for _, candidate := range []domain.AppPolicy{p, other} {
		go func() { result <- putAppPolicy(candidate) }()
	}
	first, second := <-result, <-result
	if first != nil {
		first, second = second, first
	}
	require.NoError(t, first)
	require.ErrorIs(t, second, authority.ErrConflict)
	require.Contains(t, []domain.AppPolicy{p, other}, readAppPolicy(t, testStore.AuthorityCore(), p))
}

// Exercise the shared service, including its own assignment of revisions,
// across an uninstall that leaves the installation ID available for reuse.
func TestAuthorityAppPolicyLifecycle(t *testing.T) {
	sc := newSnapshotScenario(t)
	team := seedTeamWith(t, sc.org, sc.member)
	admin := authority.Person{ID: sc.admin, Organization: sc.org, SessionID: uuid.NewString()}
	member := authority.Person{ID: sc.member, Organization: sc.org, SessionID: uuid.NewString()}
	req := authority.AppRequest{Organization: sc.org, InstallationID: sc.solutionInstallation, Digest: "sha256:example"}
	preview, err := sc.core.AppAccess(testCtx, admin, req)
	require.NoError(t, err)
	activate := authority.AppChange{AppRequest: req, InstallationRevision: preview.InstallationRevision, Kind: "activate", Generation: 1,
		Apps: []solutionhost.SolutionApp{{Solution: sc.solution, Name: "reader", Title: "Reader", Actions: []solutionhost.AppAction{
			{Label: "Read", Operation: "item.read", Call: &solutionhost.AppCall{Audience: sc.store, Binding: "store",
				Procedure: "/example.Store/GetItem", Input: "empty", Scopes: []string{sc.kind + ":read"}}},
		}}}}
	p, err := sc.core.ChangeAppAccess(testCtx, admin, activate)
	require.NoError(t, err)
	req.Revision, req.App = p.Revision, "reader"
	grant := authority.AppChange{AppRequest: req, Kind: "grant", Team: team, Role: domain.UserRole}
	granted, err := sc.core.ChangeAppAccess(testCtx, admin, grant)
	require.NoError(t, err)
	access, err := sc.core.AppAccess(testCtx, member, req)
	require.NoError(t, err)
	require.True(t, access.Held[req.App].User)

	epoch := func() uint64 {
		var n uint64
		require.NoError(t, testStore.AuthorityCore().Read(testCtx, func(tx authority.Tx) error {
			var err error
			n, err = tx.GrantEpoch(sc.member, req.InstallationID)
			return err
		}))
		return n
	}
	before := epoch()
	revoke := grant
	revoke.Kind = "revoke"
	_, err = sc.core.ChangeAppAccess(testCtx, admin, revoke)
	require.Error(t, err, "a stale tab cannot remove a new grant")
	require.Equal(t, before, epoch())
	revoke.Revision = granted.Revision
	revoked, err := sc.core.ChangeAppAccess(testCtx, admin, revoke)
	require.NoError(t, err)
	require.Greater(t, epoch(), before)
	access, err = sc.core.AppAccess(testCtx, member, req)
	require.NoError(t, err)
	require.False(t, access.Held[req.App].User)

	grant.Revision = revoked.Revision
	last, err := sc.core.ChangeAppAccess(testCtx, admin, grant)
	require.NoError(t, err)
	require.NoError(t, sc.core.Uninstall(testCtx, admin, sc.org, req.InstallationID))
	require.ErrorIs(t, testStore.AuthorityCore().Read(testCtx, func(tx authority.Tx) error {
		_, err := tx.(authority.AppTx).AppPolicy(sc.org, req.InstallationID)
		return err
	}), domain.ErrNotFound)

	approval, err := sc.core.Review(testCtx, admin, sc.org, sc.solution)
	require.NoError(t, err)
	approval.OperationID = uuid.NewString()
	inst, err := sc.core.Install(testCtx, admin, sc.org, sc.solution, "", admin.ID, &approval, nil)
	require.NoError(t, err)
	require.Equal(t, req.InstallationID, inst.ID)
	require.ErrorIs(t, putAppPolicy(last), authority.ErrConflict)
	_, err = sc.core.ChangeAppAccess(testCtx, admin, activate)
	require.Error(t, err, "stale activation after reinstall")
	activate.InstallationRevision = inst.Revision
	fresh, err := sc.core.ChangeAppAccess(testCtx, admin, activate)
	require.NoError(t, err)
	require.Greater(t, fresh.Revision, last.Revision)
	require.Empty(t, readAppPolicy(t, testStore.AuthorityCore(), fresh).Grants)
	grant.Revision = last.Revision
	_, err = sc.core.ChangeAppAccess(testCtx, admin, grant)
	require.Error(t, err, "a pre-uninstall grant request cannot cross reinstallation")
}

// A lifecycle writer can revoke the row without going through AppTx. The
// database must still remove the policy before the stable ID becomes live again.
func TestAuthorityAppPolicyStatusRevocation(t *testing.T) {
	p := seedAppPolicy(t)
	require.NoError(t, putAppPolicy(p))
	store := testStore.AuthorityCore()
	for _, status := range []domain.Status{domain.Revoked, domain.Active} {
		require.NoError(t, store.Write(testCtx, func(tx authority.Tx) error {
			inst, err := tx.Installation(p.InstallationID)
			if err != nil {
				return err
			}
			inst.Status = status
			inst.Revision++
			p.Revision = inst.Revision
			return tx.PutInstallation(inst)
		}))
		require.ErrorIs(t, store.Read(testCtx, func(tx authority.Tx) error {
			_, err := tx.(authority.AppTx).AppPolicy(p.Organization, p.InstallationID)
			return err
		}), domain.ErrNotFound)
		if status == domain.Revoked {
			require.ErrorIs(t, putAppPolicy(p), authority.ErrConflict, "even a matching revision cannot attach to a revoked installation")
		}
	}
}

func TestAuthorityAppPolicyPrivileges(t *testing.T) {
	for _, table := range []string{"authority_core_app_policies", "authority_core_app_grants"} {
		var request, control, update, truncate bool
		require.NoError(t, testPool.QueryRow(testCtx, `
			SELECT has_table_privilege('app_tenant', $1, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'),
			       has_table_privilege('app_control_plane', $1, 'SELECT')
			       AND has_table_privilege('app_control_plane', $1, 'INSERT')
			       AND has_table_privilege('app_control_plane', $1, 'DELETE'),
			       has_table_privilege('app_control_plane', $1, 'UPDATE'),
			       has_table_privilege('app_control_plane', $1, 'TRUNCATE')`, table).
			Scan(&request, &control, &update, &truncate))
		require.False(t, request, table)
		require.True(t, control, table)
		require.Equal(t, table == "authority_core_app_policies", update, table)
		require.False(t, truncate, table)
	}
	var owner string
	var definer, executable bool
	require.NoError(t, testPool.QueryRow(testCtx, `
		SELECT pg_get_userbyid(proowner), prosecdef, has_function_privilege('app_tenant', oid, 'EXECUTE')
		  FROM pg_proc WHERE oid = 'public.authority_core_app_team_deleted()'::regprocedure`).
		Scan(&owner, &definer, &executable))
	require.Equal(t, "app_control_plane", owner)
	require.True(t, definer)
	require.False(t, executable)
}
