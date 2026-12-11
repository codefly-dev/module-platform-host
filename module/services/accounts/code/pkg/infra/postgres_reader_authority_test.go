//go:build !pure

package infra_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"accounts/internal/testdb"
	"accounts/pkg/infra"
)

// The scoped reader is the one served pool whose login holds no application
// role: the Postgres agent provisions it with SELECT grants of its own. So the
// "privilege no declared role holds" comparison the request and control-plane
// logins are judged by says nothing here, and the reader is judged against what
// a read-only capability legitimately holds instead.
//
// These run against the actually-provisioned store, so they are the check that
// the policy admits the real profile. The exhaustive matrix of widenings is in
// qualification/scopedpools, on a disposable native PostgreSQL.

// readerConnection is the capability the scoped reader authenticates with.
func readerConnection(t *testing.T) string { return storeSecret(t, "read-only-connection") }

// openWithReaderLogin opens the production store with reader as its read-only
// capability and the suite's own request and control-plane capabilities.
func openWithReaderLogin(t *testing.T, reader string) (*infra.PostgresStore, error) {
	t.Helper()
	store, err := infra.NewPostgresStoreWithCapabilities(testCtx, reader,
		storeSecret(t, "read-write-connection"), storeSecret(t, "control-plane-connection"))
	if err == nil {
		t.Cleanup(store.Close)
	}
	return store, err
}

// The valid-profile positive control. The reader the Postgres agent actually
// provisions holds nothing beyond a read-only capability, so the judgement
// admits the real deployment shape rather than only refusing bad ones. It reads
// this through the same query startup refuses a reader by.
//
// What it must NOT assert is the absence of everything: the provisioned reader
// legitimately holds CONNECT on the database, USAGE on public, SELECT on the
// application relations, a default privilege granting it SELECT on tables
// created later, and — through PUBLIC, like every role in the cluster,
// app_tenant included — EXECUTE on the ordinary functions and SELECT on the
// readable system catalog. A policy that called any of those excess would
// refuse a correctly provisioned reader at startup.
func TestProvisionedReaderHoldsNothingBeyondAReadOnlyCapability(t *testing.T) {
	conn, err := pgx.Connect(testCtx, readerConnection(t))
	require.NoError(t, err)
	defer conn.Close(context.Background()) //nolint:errcheck // closing a test fixture connection

	authority, err := infra.InspectReaderAuthority(testCtx, conn)
	require.NoError(t, err)
	require.Empty(t, infra.BeyondReadOnly(authority),
		"the provisioned read-only login %q must hold nothing beyond a read-only capability", authority.Login)
	require.Equal(t, authority.Login, authority.CurrentRole,
		"the scoped reader starts as the bare login and assumes its read role per transaction")
	// The store declares app_tenant_read in runtime-read-only-roles, so the
	// agent has switched the login to it: the login reaches itself and that
	// role, and nothing else.
	var reached []string
	for _, role := range authority.Reachable {
		reached = append(reached, role.Name)
		for _, held := range []struct {
			attribute bool
			name      string
		}{
			{role.Superuser, "SUPERUSER"},
			{role.BypassRLS, "BYPASSRLS"},
			{role.CreateRole, "CREATEROLE"},
			{role.CreateDB, "CREATEDB"},
			{role.Replication, "REPLICATION"},
			{role.OwnsRelation, "ownership of a relation"},
			{role.OwnsSchema, "ownership of a schema"},
			{role.OwnsFunction, "ownership of a function"},
			{role.OwnsDatabase, "ownership of the database"},
		} {
			require.Falsef(t, held.attribute, "the provisioned reader must not reach %s through %s", held.name, role.Name)
		}
	}
	require.ElementsMatch(t, []string{authority.Login, "app_tenant_read"}, reached,
		"the reader reaches itself and its read role only")

	// And the judgement startup applies agrees.
	require.NoError(t, infra.RequireReaderLoginAuthority(testCtx, conn))
}

// A reader that can execute one of the store's own SECURITY DEFINER operations
// holds that function's owner's authority, and 22 of the 30 are owned by
// app_control_plane, whose policies span every tenant. The baseline revokes
// PUBLIC's EXECUTE on all of them and grants the reader none; startup refuses a
// reader that has been granted one.
func TestStartupRefusesAReaderThatCanExecuteAControlPlaneDefiner(t *testing.T) {
	const login = "accounts_test_definer_reader"
	reader, err := testdb.CreateReaderLogin(testCtx, login, "app_tenant_read")
	require.NoError(t, err)
	_, err = openWithReaderLogin(t, reader)
	require.NoError(t, err, "the fixture reader is read-only before the grant")

	// Resolved from the catalog rather than named, so a changed signature cannot
	// silently turn this into a test of nothing.
	var signature string
	require.NoError(t, testPool.QueryRow(testCtx, `
		SELECT proc.oid::regprocedure::text
		FROM pg_catalog.pg_proc proc
		JOIN pg_catalog.pg_namespace namespace ON namespace.oid = proc.pronamespace
		WHERE proc.prosecdef AND namespace.nspname = 'public'
		  AND pg_catalog.pg_get_userbyid(proc.proowner) = $1
		ORDER BY 1 LIMIT 1`, infra.ControlPlaneDatabaseRole).Scan(&signature))
	require.NotEmpty(t, signature)

	// The function is the control-plane role's, so the grant is that role's to
	// make. The store's owner may assume it, as its migrations do; only a
	// superuser could grant on a function it does not own.
	asControlPlaneRole := "SET LOCAL ROLE " + infra.ControlPlaneDatabaseRole
	asStoreOwner(t, asControlPlaneRole, "GRANT EXECUTE ON FUNCTION "+signature+" TO "+login)
	t.Cleanup(func() {
		asStoreOwner(t, asControlPlaneRole, "REVOKE EXECUTE ON FUNCTION "+signature+" FROM "+login)
	})

	_, err = openWithReaderLogin(t, reader)
	require.ErrorContains(t, err, "reaches beyond a read-only capability")
	require.ErrorContains(t, err, "SECURITY DEFINER function")
	require.ErrorContains(t, err, "which runs as "+infra.ControlPlaneDatabaseRole)
}

// The widenings that matter most against the real schema: an attribute that
// skips row-level security outright, a role the reader could become, ownership,
// and a write on a table the tenant policies filter.
func TestStartupRefusesAWidenedReaderCapability(t *testing.T) {
	const login = "accounts_test_widened_reader"
	const schema = "accounts_test_reader_schema"
	reader, err := testdb.CreateReaderLogin(testCtx, login, "app_tenant_read")
	require.NoError(t, err)
	_, err = openWithReaderLogin(t, reader)
	require.NoError(t, err, "the fixture reader is read-only before any widening")

	const assumeLogin = "GRANT " + login + " TO CURRENT_USER WITH INHERIT FALSE, SET TRUE"
	const releaseLogin = "REVOKE " + login + " FROM CURRENT_USER"
	for name, tc := range map[string]struct {
		widen, restore []string
		want           string
		// as is who makes the arrangement: the store's owner unless named.
		as func(*testing.T, ...string)
	}{
		// Only a role that itself bypasses row-level security may hand that
		// out, and the store's owner is not one unless it is a superuser.
		"bypasses row-level security": {
			widen:   []string{"ALTER ROLE " + login + " BYPASSRLS"},
			restore: []string{"ALTER ROLE " + login + " NOBYPASSRLS"},
			want:    login + " (BYPASSRLS)",
			as:      asFixturePrincipal,
		},
		"reaches the control-plane role": {
			widen:   []string{"GRANT app_control_plane TO " + login},
			restore: []string{"REVOKE app_control_plane FROM " + login},
			want:    "app_control_plane (a role other than the login itself",
		},
		"reaches the tenant role": {
			widen:   []string{"GRANT app_tenant TO " + login},
			restore: []string{"REVOKE app_tenant FROM " + login},
			want:    "app_tenant (a role other than the login itself",
		},
		"owns a schema": {
			// A schema is given to a role its creator may assume, and dropped
			// by its owner; the store's owner is neither until it is granted
			// the login, which it created and so administers.
			widen: []string{
				assumeLogin,
				"CREATE SCHEMA " + schema + " AUTHORIZATION " + login,
				releaseLogin,
			},
			restore: []string{
				assumeLogin,
				"SET LOCAL ROLE " + login,
				"DROP SCHEMA " + schema + " CASCADE",
				"RESET ROLE",
				releaseLogin,
			},
			want: "owns a schema",
		},
		"may write a tenant table": {
			widen:   []string{"GRANT INSERT ON public.organization_members TO " + login},
			restore: []string{"REVOKE INSERT ON public.organization_members FROM " + login},
			want:    "INSERT on table public.organization_members",
		},
		"may write a table with no row-level security": {
			widen:   []string{"GRANT UPDATE ON public.platform_admins TO " + login},
			restore: []string{"REVOKE UPDATE ON public.platform_admins FROM " + login},
			want:    "UPDATE on table public.platform_admins",
		},
	} {
		t.Run(name, func(t *testing.T) {
			arrange := asStoreOwner
			if tc.as != nil {
				arrange = tc.as
			}
			arrange(t, tc.widen...)
			t.Cleanup(func() { arrange(t, tc.restore...) })

			_, err := openWithReaderLogin(t, reader)
			require.ErrorContains(t, err, "reaches beyond a read-only capability")
			require.ErrorContains(t, err, tc.want)
		})
	}

	// A grant on the system catalog is a superuser's to make, so this one is
	// arranged by one (superuserGround), on a reader of its own there.
	t.Run("may read the role catalog", func(t *testing.T) {
		const login = login + "_catalog"
		const holds = "SELECT pg_catalog.has_table_privilege($1, 'pg_catalog.pg_authid', 'SELECT')"
		ground := theSuperuserGround(t)
		reader, err := ground.createReaderLogin(login, "app_tenant_read")
		require.NoError(t, err)
		open := func() error { return ground.open(reader, ground.request, ground.controlPlane) }
		require.NoError(t, open(), "the reader is read-only before the grant")
		require.False(t, ground.holds(t, holds, login), "the reader reads the role catalog before it is granted, so a refusal would prove nothing")

		ground.asSuperuser(t, "GRANT SELECT ON pg_catalog.pg_authid TO "+login)
		t.Cleanup(func() {
			ground.asSuperuser(t, "REVOKE SELECT ON pg_catalog.pg_authid FROM "+login)
			require.NoError(t, open(), "the reader is read-only again once the grant is revoked")
		})
		require.True(t, ground.holds(t, holds, login), "the grant did not take")

		err = open()
		require.ErrorContains(t, err, "reaches beyond a read-only capability")
		require.ErrorContains(t, err, "granted to the login on table pg_catalog.pg_authid")
	})
}
