//go:build !pure

package infra_test

import (
	"context"
	"fmt"
	"testing"

	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"accounts/internal/testdb"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// The control-plane login — which the billing, webhook-projection and job
// worker pools share — reaches app_control_plane and the three worker roles,
// which span tenants through the exact-role policies and grants the migrations
// give them and nothing else. Every new connection on those pools is judged
// against that declared set, the way a request connection is judged against
// app_tenant: an attribute that skips RLS, a role the store does not declare,
// or a privilege the login holds for itself would reach every cross-tenant path
// at once.

// openWithControlPlaneLogin opens the production store with control as its
// control-plane capability and the suite's own reader and request capabilities.
func openWithControlPlaneLogin(t *testing.T, control string) (*infra.PostgresStore, error) {
	t.Helper()
	store, err := infra.NewPostgresStoreWithCapabilities(testCtx,
		storeSecret(t, "read-only-connection"), storeSecret(t, "read-write-connection"), control)
	if err == nil {
		t.Cleanup(store.Close)
	}
	return store, err
}

// Startup refuses a control-plane login that holds, or reaches a role holding,
// an attribute past its declared roles, a role the store does not declare for
// it, or a privilege none of its declared roles holds.
func TestStartupRefusesAControlPlaneLoginBeyondItsDeclaredRoles(t *testing.T) {
	const login = "accounts_test_widened_control_plane"
	control, err := testdb.CreateLogin(testCtx, login, crossTenantRoles...)
	require.NoError(t, err)
	_, err = openWithControlPlaneLogin(t, control)
	require.NoError(t, err, "the login is bounded by its declared roles before any change")

	for name, tc := range map[string]struct {
		change, restore, want string
		// as is who makes the arrangement: the store's owner unless named.
		as func(*testing.T, ...string)
	}{
		// Only a role that itself bypasses row-level security may hand that
		// out, and the store's owner is not one unless it is a superuser.
		"bypassrls": {
			change:  "ALTER ROLE " + login + " BYPASSRLS",
			restore: "ALTER ROLE " + login + " NOBYPASSRLS",
			want:    login + " (BYPASSRLS)",
			as:      asFixturePrincipal,
		},
		"createdb": {
			change:  "ALTER ROLE " + login + " CREATEDB",
			restore: "ALTER ROLE " + login + " NOCREATEDB",
			want:    login + " (CREATEDB)",
		},
		"undeclared role": {
			change:  "GRANT app_tenant TO " + login,
			restore: "REVOKE app_tenant FROM " + login,
			want:    "app_tenant (a role other than app_control_plane",
		},
		// No declared role may truncate: PostgreSQL applies no row-level
		// security to TRUNCATE.
		"direct table grant": {
			change:  "GRANT TRUNCATE ON public.platform_admins TO " + login,
			restore: "REVOKE ALL ON public.platform_admins FROM " + login,
			want:    "TRUNCATE on table public.platform_admins (held by the login",
		},
	} {
		t.Run(name, func(t *testing.T) {
			arrange := asStoreOwner
			if tc.as != nil {
				arrange = tc.as
			}
			arrange(t, tc.change)
			t.Cleanup(func() { arrange(t, tc.restore) })

			_, err := openWithControlPlaneLogin(t, control)
			require.ErrorContains(t, err, fmt.Sprintf("control-plane Postgres login %q reaches beyond the roles the store declares for it", login))
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// The control-plane login is judged on every connection made, not only on the
// ones startup opens: a membership granted after the store started refuses the
// next connection of that login — here, a worker capability opened after the
// grant. The judgement reads the whole catalog, so it runs once per physical
// connection (as it always has), not once per transaction.
func TestControlPlaneLoginIsJudgedOnEveryNewConnection(t *testing.T) {
	const login = "accounts_test_rejudged_control_plane"
	control, err := testdb.CreateLogin(testCtx, login, crossTenantRoles...)
	require.NoError(t, err)
	store, err := openWithControlPlaneLogin(t, control)
	require.NoError(t, err)
	require.NoError(t, store.WithControlPlane(testCtx, func(context.Context) error { return nil }))

	asStoreOwner(t, "GRANT app_tenant TO "+login)
	t.Cleanup(func() { asStoreOwner(t, "REVOKE app_tenant FROM "+login) })

	worker, err := infra.NewJobWorkerPoolFromURL(testCtx, control)
	if err == nil {
		worker.Close()
	}
	require.ErrorContains(t, err, "app_tenant (a role other than app_control_plane")
}

// A worker pool authenticates as the control-plane login and is judged as the
// control-plane pool is, before its PrepareConn selects the worker role.
func TestWorkerPoolRefusesAControlPlaneLoginBeyondItsDeclaredRoles(t *testing.T) {
	const login = "accounts_test_widened_worker"
	control, err := testdb.CreateLogin(testCtx, login, crossTenantRoles...)
	require.NoError(t, err)
	asStoreOwner(t, "GRANT TRUNCATE ON public.platform_admins TO "+login)
	t.Cleanup(func() { asStoreOwner(t, "REVOKE ALL ON public.platform_admins FROM "+login) })

	for name, open := range map[string]func(context.Context, string) (*infra.WorkerDatabase, error){
		"billing":            infra.NewBillingWorkerPoolFromURL,
		"webhook-projection": infra.NewWebhookProjectionPoolFromURL,
		"job":                infra.NewJobWorkerPoolFromURL,
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := open(testCtx, control)
			if err == nil {
				pool.Close()
			}
			require.ErrorContains(t, err, "TRUNCATE on table public.platform_admins (held by the login")
		})
	}
}

// A control-plane transaction runs as app_control_plane and a worker's as its
// role, each with no tenant or user bound, whatever role the login's sessions
// default to: service-postgres assumes the role and clears both settings, and
// their retired aliases, for every transaction.
func TestControlPlaneAndWorkerTransactionsRunAsTheirRoleWithNoScope(t *testing.T) {
	type state struct{ role, org, user, legacyOrg, legacyUser string }
	read := func(ctx context.Context, q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (got state, err error) {
		err = q.QueryRow(ctx, `SELECT current_user::text,
			coalesce(current_setting('codefly.current_tenant_id', true), ''),
			coalesce(current_setting('codefly.current_user_id', true), ''),
			coalesce(current_setting('app.current_org_id', true), ''),
			coalesce(current_setting('app.current_user_id', true), '')`).Scan(&got.role, &got.org, &got.user, &got.legacyOrg, &got.legacyUser)
		return got, err
	}

	var controlPlane state
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		var err error
		controlPlane, err = read(ctx, storetx.Tx(ctx))
		return err
	}))
	require.Equal(t, state{role: "app_control_plane"}, controlPlane)

	worker, err := infra.NewJobWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(worker.Close)
	for name, run := range map[string]func(func(context.Context, scopedpostgres.ReadTx) error) error{
		"read": func(fn func(context.Context, scopedpostgres.ReadTx) error) error { return worker.Read(testCtx, fn) },
		"write": func(fn func(context.Context, scopedpostgres.ReadTx) error) error {
			return worker.Write(testCtx, func(ctx context.Context, tx scopedpostgres.WriteTx) error { return fn(ctx, tx) })
		},
	} {
		var got state
		require.NoError(t, run(func(ctx context.Context, tx scopedpostgres.ReadTx) error {
			var err error
			got, err = read(ctx, tx)
			return err
		}), name)
		require.Equal(t, state{role: "app_job_worker"}, got, name)
	}
}
