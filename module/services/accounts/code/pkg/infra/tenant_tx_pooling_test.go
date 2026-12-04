//go:build !pure

package infra_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// TestWithOrgTx_OrgIDIsTransactionLocal_NoPoolLeak pins the single
// highest-consequence multi-tenant RLS footgun: codefly.current_tenant_id MUST
// be transaction-scoped (set via set_config(..., is_local => true) /
// SET LOCAL), never session-scoped. A session-scoped GUC survives on the
// physical connection after the transaction ends, so the next checkout —
// under an external transaction-mode pooler (PgBouncer), a *different*
// client — would inherit the previous tenant's org id and read its rows.
//
// What makes the leak observable is that this test drives the pool
// sequentially from one goroutine: once WithOrgTx commits and releases,
// the pool holds exactly one idle connection, and pgxpool hands an idle
// connection back before opening a new one — so every read below lands on
// the same server connection WithOrgTx just used. The store installs no
// release hook (see singleConnStore), so the request pool's reset on release
// cannot scrub the GUC and hide the leak. The single-connection cap is a
// backstop that forecloses even a concurrent second connection. If someone
// changed set_config's is_local arg to false, or used SET instead of SET
// LOCAL, the post-commit read would return the org id and this test would
// fail.
func TestWithOrgTx_OrgIDIsTransactionLocal_NoPoolLeak(t *testing.T) {
	const (
		orgA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		orgB = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	)

	single, singlePool := singleConnStore(t)

	// Inside the transaction the GUC is set — the RLS policies read it.
	require.NoError(t, single.WithOrgTx(testCtx, orgA, func(ctx context.Context) error {
		require.Equal(t, orgA, currentOrgID(t, txFromCtx(t, ctx)),
			"codefly.current_tenant_id must be visible to the policy inside WithOrgTx")
		return nil
	}))

	// The tx has committed and its connection is back in the single-slot
	// pool. The next borrower on that exact connection MUST see no tenant
	// context — a bare (un-wrapped) query is fail-closed.
	require.Empty(t, currentOrgID(t, singlePool),
		"codefly.current_tenant_id leaked past its transaction onto the pooled connection")

	// A second tenant reuses the same connection. The in-tx read only
	// confirms the mechanism re-engages for orgB — a leaked session GUC
	// would be masked here anyway, since the fresh SET LOCAL overrides it.
	// The leak check is the post-commit require.Empty below: it proves
	// orgB's value, like orgA's, does not survive onto the pooled
	// connection, so there is no cross-transaction (hence no cross-client)
	// carryover.
	require.NoError(t, single.WithOrgTx(testCtx, orgB, func(ctx context.Context) error {
		require.Equal(t, orgB, currentOrgID(t, txFromCtx(t, ctx)))
		return nil
	}))
	require.Empty(t, currentOrgID(t, singlePool),
		"orgB's codefly.current_tenant_id leaked past its transaction onto the pooled connection")
}

// singleConnStore opens a dedicated store over the request login whose pool
// is capped at one physical connection, with the same scope settings, aliases
// and role the production request Store binds, and returns that pool too, so
// what one transaction leaves on the connection is exactly what the next
// borrower finds there. The cap is a backstop to the tests' sequential
// access; asserting it applied keeps the pool_max_conns URL parameter from
// silently becoming a no-op — e.g. against a keyword-form DSN — which would let
// the pool open a second, clean connection and make the tests vacuous.
func singleConnStore(t *testing.T) (*infra.PostgresStore, *pgxpool.Pool) {
	t.Helper()
	url := storeSecret(t, "read-write-connection")
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	config, err := pgxpool.ParseConfig(url + sep + "pool_max_conns=1")
	require.NoError(t, err)
	pool, err := pgxpool.NewWithConfig(testCtx, config)
	require.NoError(t, err)
	store, err := infra.StoreOnPool(pool)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	require.Equal(t, int32(1), pool.Config().MaxConns,
		"pool_max_conns=1 did not apply — the single-connection backstop is a no-op")
	return store, pool
}

type orgIDQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func currentOrgID(t *testing.T, q orgIDQuerier) string {
	t.Helper()
	var got string
	require.NoError(t, q.QueryRow(testCtx,
		"SELECT coalesce(current_setting('codefly.current_tenant_id', true), '')").Scan(&got))
	return got
}

func txFromCtx(t *testing.T, ctx context.Context) storetx.Executor {
	t.Helper()
	tx := storetx.Tx(ctx)
	require.NotNil(t, tx, "WithOrgTx must place its tx on the context")
	return tx
}

func currentUserID(t *testing.T, q orgIDQuerier) string {
	t.Helper()
	var got string
	require.NoError(t, q.QueryRow(testCtx,
		"SELECT coalesce(current_setting('codefly.current_user_id', true), '')").Scan(&got))
	return got
}

// poisonSession leaves a session-level org and user binding on the single
// connection of store's pool — the state a borrower that used
// set_config(..., false) or SET, rather than a transaction-local binding,
// would hand the next one.
func poisonSession(t *testing.T, pool *pgxpool.Pool, orgID, userID string) {
	t.Helper()
	_, err := pool.Exec(testCtx,
		"SELECT set_config('codefly.current_tenant_id', $1, false), set_config('codefly.current_user_id', $2, false)", orgID, userID)
	require.NoError(t, err)
	require.Equal(t, orgID, currentOrgID(t, pool), "the session binding really did survive its statement")
	require.Equal(t, userID, currentUserID(t, pool))
}

// Every request transaction binds the whole request scope, not only the half it
// carries: WithOrgTx clears the user, WithUserTx clears the org, and
// As(identity) clears whichever the identity lacks. Otherwise a session-level
// user binding left on the connection would serve the previous user's sessions
// and mfa_devices rows inside the next caller's org transaction.
func TestRequestTransactionsClearTheBindingTheyDoNotCarry(t *testing.T) {
	const (
		staleOrg  = "cccccccc-cccc-cccc-cccc-cccccccccccc"
		staleUser = "dddddddd-dddd-dddd-dddd-dddddddddddd"
		orgID     = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
		userID    = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	)
	for name, tc := range map[string]struct {
		run      func(store *infra.PostgresStore, fn func(ctx context.Context) error) error
		wantOrg  string
		wantUser string
	}{
		"WithOrgTx": {
			run: func(store *infra.PostgresStore, fn func(ctx context.Context) error) error {
				return store.WithOrgTx(testCtx, orgID, fn)
			},
			wantOrg: orgID,
		},
		"WithUserTx": {
			run: func(store *infra.PostgresStore, fn func(ctx context.Context) error) error {
				return store.WithUserTx(testCtx, userID, fn)
			},
			wantUser: userID,
		},
		"As a user without an org": {
			run: func(store *infra.PostgresStore, fn func(ctx context.Context) error) error {
				return store.As(business.Identity{UserID: userID}).Within(testCtx, fn)
			},
			wantUser: userID,
		},
		"As an org without a user": {
			run: func(store *infra.PostgresStore, fn func(ctx context.Context) error) error {
				return store.As(business.Identity{OrgID: orgID}).Within(testCtx, fn)
			},
			wantOrg: orgID,
		},
	} {
		t.Run(name, func(t *testing.T) {
			single, singlePool := singleConnStore(t)
			poisonSession(t, singlePool, staleOrg, staleUser)
			require.NoError(t, tc.run(single, func(ctx context.Context) error {
				tx := txFromCtx(t, ctx)
				require.Equal(t, tc.wantOrg, currentOrgID(t, tx), "org binding inside the transaction")
				require.Equal(t, tc.wantUser, currentUserID(t, tx), "user binding inside the transaction")
				return nil
			}))
		})
	}
}
