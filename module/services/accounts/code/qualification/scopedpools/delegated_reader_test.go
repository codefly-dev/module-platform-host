//go:build !pure

package scopedpools

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"accounts/pkg/auth"
	"accounts/pkg/infra"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// The store declares app_tenant_read as its runtime-read-only role, so the
// Postgres agent provisions the scoped reader's login by exclusive reader
// delegation: it revokes the login's own SELECT and grants it membership of
// that role, which the login (NOINHERIT) must assume to read anything. Every
// request read assumes that role (service-postgres, PrivilegedRead), so a
// reader not yet delegated it — SELECT of its own and no role — is refused at
// startup rather than served.
//
// This drives the production constructor and a production read
// (GetOrgMembership, which reads through readAs) against both shapes on a
// disposable native PostgreSQL: the undelegated reader is refused, and the
// delegated one reads its own tenant's row while a write by it is refused.
//
// Like connection_policy_test.go it creates organization_members in public —
// where the store's tables live, and the only schema whose policies startup
// reads the scope settings from — and drops it when done, so the qualification
// test that creates it afterwards starts clean.

const delegatedReadRole = "app_tenant_read"

const (
	delegatedOrgA  = "50000000-0000-0000-0000-000000000001"
	delegatedOrgB  = "50000000-0000-0000-0000-000000000002"
	delegatedUserA = "60000000-0000-0000-0000-000000000001"
)

func TestScopedReaderServesOnlyThroughItsDelegatedReadRole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dsn := os.Getenv("ACCOUNTS_SCOPED_POOL_TEST_DSN")
	if dsn == "" {
		t.Skip("use scripts/qualify-scoped-pools.py for a disposable native PostgreSQL fixture")
	}
	base, err := url.Parse(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", base.Hostname())
	require.Equal(t, "/scoped_pools_fixture", base.Path)

	admin, err := pgx.Connect(ctx, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	exec := func(t *testing.T, statements ...string) {
		t.Helper()
		for _, statement := range statements {
			_, err := admin.Exec(ctx, statement)
			require.NoError(t, err, statement)
		}
	}

	EnsureStoreBaseline(t, ctx, admin)
	exec(t, `
 DO $$ BEGIN
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dr_reader') THEN CREATE ROLE dr_reader LOGIN NOINHERIT PASSWORD 'dr_reader-pw'; END IF;
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dr_writer') THEN CREATE ROLE dr_writer LOGIN NOINHERIT PASSWORD 'dr_writer-pw'; END IF;
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dr_control') THEN CREATE ROLE dr_control LOGIN NOINHERIT PASSWORD 'dr_control-pw'; END IF;
 END $$;
 ALTER ROLE dr_reader SET default_transaction_read_only = on;
 GRANT app_tenant TO dr_writer;
 ALTER ROLE dr_writer SET role = 'app_tenant';
 GRANT app_control_plane, app_job_worker TO dr_control;
 ALTER ROLE dr_control SET role = 'app_control_plane';
 DROP TABLE IF EXISTS organization_members CASCADE;
 GRANT USAGE ON SCHEMA public TO dr_reader;
 CREATE TABLE organization_members(org_id uuid, user_id uuid, role text, joined_at timestamptz DEFAULT now());
 ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;
 ALTER TABLE organization_members FORCE ROW LEVEL SECURITY;
 -- Like the store's tenant policies, this names no role: it applies to PUBLIC,
 -- so to the bare login and to the read role alike.
 CREATE POLICY member_scope ON organization_members
   USING (org_id::text = current_setting('codefly.current_tenant_id', true)
      AND user_id::text = current_setting('codefly.current_user_id', true));
 GRANT SELECT ON organization_members TO dr_reader;
 INSERT INTO organization_members(org_id, user_id, role) VALUES
   ('`+delegatedOrgA+`','`+delegatedUserA+`','member'),
   ('`+delegatedOrgB+`','`+delegatedUserA+`','admin');
 `)
	t.Cleanup(func() {
		ctx := context.Background()
		for _, statement := range []string{
			"DROP TABLE IF EXISTS organization_members CASCADE",
			// The read role is store baseline (EnsureStoreBaseline) the other
			// fixtures grant to their own readers; only this login's membership
			// is undone.
			"REVOKE " + delegatedReadRole + " FROM dr_reader",
		} {
			_, _ = admin.Exec(ctx, statement)
		}
	})

	connection := func(principal string, pooled bool) string {
		copied := *base
		copied.User = url.UserPassword(principal, principal+"-pw")
		query := copied.Query()
		query.Set("application_name", "delegated_reader_"+principal)
		if pooled {
			query.Set("pool_max_conns", "1")
		}
		copied.RawQuery = query.Encode()
		return copied.String()
	}
	t.Setenv("ACCOUNTS_DATABASE_TRANSPORT", "")
	t.Setenv("POSTGRES_TOKEN_FILE", "")
	t.Setenv("POSTGRES_TOKEN_FILES", "")
	readerDSN, writerDSN, controlDSN := connection("dr_reader", true), connection("dr_writer", true), connection("dr_control", true)
	// rawReaderDSN is the reader's credential for a single connection of its own.
	rawReaderDSN := connection("dr_reader", false)
	open := func(t *testing.T) (*infra.PostgresStore, error) {
		t.Helper()
		store, err := infra.NewPostgresStoreWithCapabilities(ctx, readerDSN, writerDSN, controlDSN)
		if err == nil {
			t.Cleanup(store.Close)
		}
		return store, err
	}

	// requireServes opens the production store and reads through readAs: tenant
	// A's own row, and not tenant B's.
	requireServes := func(t *testing.T) {
		t.Helper()
		store, err := open(t)
		require.NoError(t, err, "the production constructor must admit this reader")
		membership, err := store.GetOrgMembership(auth.WithVerifiedDatabaseIdentity(ctx, delegatedUserA, delegatedOrgA), delegatedOrgA, delegatedUserA)
		require.NoError(t, err)
		require.NotNil(t, membership, "the reader must read its own tenant's row")
		require.Equal(t, delegatedOrgA, membership.OrgId)
		require.Equal(t, delegatedUserA, membership.UserId)
		other, err := store.GetOrgMembership(auth.WithVerifiedDatabaseIdentity(ctx, delegatedUserA, delegatedOrgB), delegatedOrgB, delegatedUserA)
		require.NoError(t, err)
		require.NotNil(t, other)
		require.Equal(t, delegatedOrgB, other.OrgId, "each read sees its own tenant only")
		store.Close()
	}

	// requireWriteRefused writes as the reader's login exactly as readAs reads —
	// assuming the read role when the login holds it — first in the login's own
	// read-only default, then in an explicitly READ WRITE transaction, so the
	// refusal is shown to come from the privileges and not only from READ ONLY.
	requireWriteRefused := func(t *testing.T) {
		t.Helper()
		raw, err := pgx.Connect(ctx, rawReaderDSN)
		require.NoError(t, err)
		defer raw.Close(context.Background()) //nolint:errcheck // closing a test fixture connection
		for mode, wantCode := range map[pgx.TxAccessMode]string{"": "25006", pgx.ReadWrite: "42501"} {
			tx, err := raw.BeginTx(ctx, pgx.TxOptions{AccessMode: mode})
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `
				SELECT CASE WHEN EXISTS (
					SELECT 1 FROM pg_catalog.pg_roles role
					WHERE role.rolname = $1 AND pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
				) THEN pg_catalog.set_config('role', $1, true) END`, delegatedReadRole)
			require.NoError(t, err)
			_, err = tx.Exec(ctx, `INSERT INTO organization_members(org_id, user_id, role) VALUES ($1, $2, 'owner')`, delegatedOrgA, delegatedUserA)
			var pgErr *pgconn.PgError
			require.ErrorAsf(t, err, &pgErr, "a write by the reader must be refused (mode %q)", mode)
			require.Equal(t, wantCode, pgErr.Code, "mode %q: %s", mode, pgErr.Message)
			require.NoError(t, tx.Rollback(ctx))
		}
	}

	t.Run("direct SELECT, no role: refused at startup", func(t *testing.T) {
		_, err := open(t)
		require.Error(t, err, "a reader that cannot assume the read role must not serve")
		require.ErrorContains(t, err, delegatedReadRole)
		requireWriteRefused(t)
	})

	// The agent's delegation, as controlplane.ReconcileRuntimeAccess makes it
	// for a declared reader role no migration created: a NOLOGIN NOINHERIT role
	// holding USAGE and SELECT, the login's own SELECT revoked, and the login
	// granted the role (INHERIT FALSE, from the login's NOINHERIT; SET TRUE).
	exec(t,
		"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='"+delegatedReadRole+"') THEN CREATE ROLE "+delegatedReadRole+" NOLOGIN NOINHERIT; END IF; END $$",
		"GRANT USAGE ON SCHEMA public TO "+delegatedReadRole,
		"GRANT SELECT ON organization_members TO "+delegatedReadRole,
		"REVOKE SELECT ON organization_members FROM dr_reader",
		"GRANT "+delegatedReadRole+" TO dr_reader",
	)

	t.Run("delegated read role, direct SELECT revoked", func(t *testing.T) {
		// The bare login now reads nothing: the read below succeeds only because
		// readAs assumes the read role.
		raw, err := pgx.Connect(ctx, rawReaderDSN)
		require.NoError(t, err)
		var count int
		err = raw.QueryRow(ctx, `SELECT count(*) FROM organization_members`).Scan(&count)
		_ = raw.Close(context.Background())
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr, "the delegated login holds no SELECT of its own")
		require.Equal(t, "42501", pgErr.Code)

		requireServes(t)
		requireWriteRefused(t)
	})

	// The boundary admits the read role and nothing more: a write granted to the
	// role, or a second role beside it, refuses the reader before it serves.
	for name, tc := range map[string]struct{ widen, restore, want string }{
		"the read role is granted a write": {
			"GRANT INSERT ON organization_members TO " + delegatedReadRole,
			"REVOKE INSERT ON organization_members FROM " + delegatedReadRole,
			"INSERT on table public.organization_members",
		},
		"the login also reaches app_tenant": {
			"GRANT app_tenant TO dr_reader",
			"REVOKE app_tenant FROM dr_reader",
			"app_tenant (a role other than the login itself or " + delegatedReadRole + ")",
		},
		"the read role reaches the control-plane role": {
			"GRANT app_control_plane TO " + delegatedReadRole,
			"REVOKE app_control_plane FROM " + delegatedReadRole,
			"app_control_plane",
		},
	} {
		t.Run(name, func(t *testing.T) {
			exec(t, tc.widen)
			t.Cleanup(func() { _, _ = admin.Exec(context.Background(), tc.restore) })
			_, err := open(t)
			require.Error(t, err, "the production constructor must refuse this reader")
			require.ErrorContains(t, err, tc.want)
			exec(t, tc.restore)
			requireServes(t)
		})
	}
}
