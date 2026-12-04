//go:build !pure

package infra_test

import (
	"context"
	"errors"
	"testing"
	"time"

	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// Every transaction accounts opens is opened by service-postgres. These tests
// hold the three places the module leans on the library for more than one
// callback — the module-authority fence a caller keeps open while it does
// other work, the installation paths' switch to the job worker inside a
// control-plane transaction, and the two logins the request Store runs on —
// to what the database actually does, on the agent's own logins.

// moduleEnvelopeLock is the shared lock LiveModuleAuthority takes on the fence
// and the envelope writer takes exclusively.
const moduleEnvelopeLock = `hashtextextended('module-envelope-installation',0)`

// tryEnvelopeWriterLock reports whether a writer could take the envelope lock
// now, from a control-plane transaction on a connection of its own.
func tryEnvelopeWriterLock(t *testing.T) bool {
	t.Helper()
	var got bool
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(`+moduleEnvelopeLock+`)`).Scan(&got)
	}))
	return got
}

// The fence holds its lock across other transactions, which commit on their
// own while it is held, and lets it go when it is released — or when the
// caller's context ends. It runs as app_control_plane with no request scope,
// and the context BeginModuleAuthorityUse returns stays usable after release,
// so its ~95 callers keep their shape.
func TestModuleAuthorityFenceHoldsItsLockAcrossOtherTransactions(t *testing.T) {
	require.True(t, tryEnvelopeWriterLock(t), "nothing holds the envelope lock before the fence")

	ctx, release, err := testStore.BeginModuleAuthorityUse(testCtx)
	require.NoError(t, err)
	released := false
	t.Cleanup(func() {
		if !released {
			release()
		}
	})

	var role, org, user string
	require.NoError(t, infra.QueryOnModuleAuthorityFence(ctx, `SELECT current_user::text,
		coalesce(current_setting('codefly.current_tenant_id', true), ''),
		coalesce(current_setting('codefly.current_user_id', true), '')`, &role, &org, &user))
	require.Equal(t, "app_control_plane", role)
	require.Empty(t, org, "the fence binds no tenant")
	require.Empty(t, user, "the fence binds no user")

	var none any
	require.NoError(t, infra.QueryOnModuleAuthorityFence(ctx, `SELECT pg_advisory_xact_lock_shared(`+moduleEnvelopeLock+`)::text`, &none))

	// Under the fence: a writer is held off, and other work commits on its own.
	require.False(t, tryEnvelopeWriterLock(t), "the fence's shared lock must hold off the envelope writer")
	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	renamed := "fenced-" + business.NewIDString()
	require.NoError(t, testStore.WithControlPlane(ctx, func(ctx context.Context) error {
		_, err := storetx.Tx(ctx).Exec(ctx, `UPDATE organizations SET name = $2 WHERE id = $1`, orgID, renamed)
		return err
	}), "a transaction of its own runs and commits while the fence is held")
	require.False(t, tryEnvelopeWriterLock(t), "and the fence still holds its lock after it")

	release()
	released = true
	require.True(t, tryEnvelopeWriterLock(t), "release lets the lock go")
	require.Equal(t, renamed, orgName(t, orgID), "the work done under the fence committed on its own")

	// The context handed back keeps working after release.
	require.NoError(t, testStore.WithControlPlane(ctx, func(context.Context) error { return nil }))
	_, _, err = testStore.BeginModuleAuthorityUse(ctx)
	require.ErrorContains(t, err, "already released", "a released fence is not reopened on the same context")
}

// A fence nobody releases ends with its caller's context: the library rolls
// the held transaction back, so it keeps neither a connection nor a lock.
func TestModuleAuthorityFenceEndsWithItsContext(t *testing.T) {
	caller, cancel := context.WithCancel(testCtx)
	ctx, release, err := testStore.BeginModuleAuthorityUse(caller)
	require.NoError(t, err)
	defer release()
	var none any
	require.NoError(t, infra.QueryOnModuleAuthorityFence(ctx, `SELECT pg_advisory_xact_lock_shared(`+moduleEnvelopeLock+`)::text`, &none))
	require.False(t, tryEnvelopeWriterLock(t))

	cancel()
	require.Eventually(t, func() bool { return tryEnvelopeWriterLock(t) }, 5*time.Second, 50*time.Millisecond,
		"a fence whose context ended must not keep its lock")
}

func orgName(t *testing.T, orgID string) string {
	t.Helper()
	var name string
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT name FROM organizations WHERE id = $1`, orgID).Scan(&name)
	}))
	return name
}

// scopeState is the role and request scope a statement runs with.
type scopeState struct{ role, org, user, legacyOrg string }

func readScopeState(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (got scopeState, err error) {
	err = q.QueryRow(ctx, `SELECT current_user::text,
		coalesce(current_setting('codefly.current_tenant_id', true), ''),
		coalesce(current_setting('codefly.current_user_id', true), ''),
		coalesce(current_setting('app.current_org_id', true), '')`).Scan(&got.role, &got.org, &got.user, &got.legacyOrg)
	return got, err
}

// installationJobCount counts the installation-step jobs enqueued for
// installation, as the job worker reads them.
func installationJobCount(t *testing.T, orgID, installationID string) int {
	t.Helper()
	worker, err := infra.NewJobWorkerPool(testCtx)
	require.NoError(t, err)
	defer worker.Close()
	var count int
	require.NoError(t, worker.Read(testCtx, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM job_messages
			WHERE organization_id = $1 AND attributes->>'codefly.installation_id' = $2`, orgID, installationID).Scan(&count)
	}))
	return count
}

// The installation paths enqueue a tenant's job inside their control-plane
// transaction: the library switches to app_job_worker bound to the
// organization for the insert, and back to app_control_plane with no scope
// after it. Both effects are one transaction: when anything after the switch
// fails, the control-plane write before it and the job inside it roll back
// together.
func TestInstallationJobIsAtomicWithItsControlPlaneTransaction(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	before := orgName(t, orgID)

	enqueue := func(ctx context.Context, installationID string) error {
		req, err := business.NewInstallationStepJob(business.InstallationStep{
			InstallationID: installationID, OrganizationID: orgID, Revision: 1,
		}, business.NewIDString())
		if err != nil {
			return err
		}
		_, err = infra.InsertInstallationJob(ctx, orgID, req)
		return err
	}

	t.Run("role and scope switch and are restored", func(t *testing.T) {
		require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
			outside, err := readScopeState(ctx, storetx.Tx(ctx))
			require.NoError(t, err)
			require.Equal(t, scopeState{role: "app_control_plane"}, outside)

			require.NoError(t, infra.AsJobWorker(ctx, orgID, func(ctx context.Context, q infra.QueryExecutor) error {
				inside, err := readScopeState(ctx, q)
				require.NoError(t, err)
				require.Equal(t, scopeState{role: "app_job_worker", org: orgID, legacyOrg: orgID}, inside,
					"the job worker runs bound to the organization, under both generations of the setting")
				return nil
			}))

			after, err := readScopeState(ctx, storetx.Tx(ctx))
			require.NoError(t, err)
			require.Equal(t, scopeState{role: "app_control_plane"}, after, "the control plane and its empty scope are restored")
			return nil
		}))
	})

	t.Run("a failure after the switch rolls back both effects", func(t *testing.T) {
		installationID := business.NewIDString()
		failure := errors.New("the step after the enqueue failed")
		err := testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
			if _, err := storetx.Tx(ctx).Exec(ctx, `UPDATE organizations SET name = $2 WHERE id = $1`, orgID, "rolled-back"); err != nil {
				return err
			}
			if err := enqueue(ctx, installationID); err != nil {
				return err
			}
			// The job is there, inside the transaction, before it fails.
			var count int
			if err := infra.AsJobWorker(ctx, orgID, func(ctx context.Context, q infra.QueryExecutor) error {
				return q.QueryRow(ctx, `SELECT count(*) FROM job_messages WHERE attributes->>'codefly.installation_id' = $1`, installationID).Scan(&count)
			}); err != nil {
				return err
			}
			require.Equal(t, 1, count)
			return failure
		})
		require.ErrorIs(t, err, failure)
		require.Equal(t, before, orgName(t, orgID), "the control-plane write rolled back")
		require.Zero(t, installationJobCount(t, orgID, installationID), "the job enqueued in the same transaction rolled back")
	})

	t.Run("a failure inside the switch rolls back both effects", func(t *testing.T) {
		installationID := business.NewIDString()
		failure := errors.New("the job worker's step failed")
		err := testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
			if _, err := storetx.Tx(ctx).Exec(ctx, `UPDATE organizations SET name = $2 WHERE id = $1`, orgID, "rolled-back"); err != nil {
				return err
			}
			if err := enqueue(ctx, installationID); err != nil {
				return err
			}
			return infra.AsJobWorker(ctx, orgID, func(context.Context, infra.QueryExecutor) error { return failure })
		})
		require.ErrorIs(t, err, failure)
		require.Equal(t, before, orgName(t, orgID))
		require.Zero(t, installationJobCount(t, orgID, installationID))
	})

	t.Run("a committed transaction keeps both effects", func(t *testing.T) {
		installationID := business.NewIDString()
		renamed := "committed-" + business.NewIDString()
		require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
			if _, err := storetx.Tx(ctx).Exec(ctx, `UPDATE organizations SET name = $2 WHERE id = $1`, orgID, renamed); err != nil {
				return err
			}
			return enqueue(ctx, installationID)
		}))
		require.Equal(t, renamed, orgName(t, orgID))
		require.Equal(t, 1, installationJobCount(t, orgID, installationID))
	})

	t.Run("the switch is refused outside a control-plane write", func(t *testing.T) {
		err := testStore.WithControlPlaneReadSnapshot(testCtx, func(ctx context.Context) error {
			return infra.AsJobWorker(ctx, orgID, func(context.Context, infra.QueryExecutor) error { return nil })
		})
		require.ErrorContains(t, err, "control-plane write transaction")
		err = testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
			return infra.AsJobWorker(ctx, orgID, func(context.Context, infra.QueryExecutor) error { return nil })
		})
		require.ErrorContains(t, err, "control-plane write transaction")
	})
}

// requireInsufficientPrivilege asserts err is the database's 42501.
func requireInsufficientPrivilege(t *testing.T, err error, msgAndArgs ...any) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr, msgAndArgs...)
	require.Equal(t, "42501", pgErr.Code, msgAndArgs...)
}

// The request Store runs on the agent's two logins. A read runs as
// app_tenant_read on the read-only login and a write as app_tenant on the
// read-write login; neither login can assume the other's role, and neither
// holds a table privilege as itself, so a connection that skips the Store
// reads nothing.
func TestRequestStoreRunsOnTheAgentsTwoLogins(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	readOnly := storeSecret(t, "read-only-connection")
	readWrite := storeSecret(t, "read-write-connection")

	t.Run("a read is app_tenant_read and a write app_tenant, each bound to its scope", func(t *testing.T) {
		require.NoError(t, testStore.WithOrgReadSnapshot(testCtx, orgID, func(ctx context.Context) error {
			got, err := readScopeState(ctx, storetx.Tx(ctx))
			require.NoError(t, err)
			require.Equal(t, scopeState{role: "app_tenant_read", org: orgID, legacyOrg: orgID}, got)
			return nil
		}))
		require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
			got, err := readScopeState(ctx, storetx.Tx(ctx))
			require.NoError(t, err)
			require.Equal(t, scopeState{role: "app_tenant", org: orgID, legacyOrg: orgID}, got)
			return nil
		}))
		require.NoError(t, testStore.WithUserTx(testCtx, userID, func(ctx context.Context) error {
			got, err := readScopeState(ctx, storetx.Tx(ctx))
			require.NoError(t, err)
			require.Equal(t, scopeState{role: "app_tenant", user: userID}, got)
			return nil
		}))
	})

	t.Run("a read cannot write and cannot assume the write role", func(t *testing.T) {
		err := testStore.WithOrgReadSnapshot(testCtx, orgID, func(ctx context.Context) error {
			var role string
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT set_config('role', 'app_tenant', true)`).Scan(&role)
		})
		requireInsufficientPrivilege(t, err, "a read transaction assumed the write role")
		err = testStore.WithOrgReadSnapshot(testCtx, orgID, func(ctx context.Context) error {
			_, err := storetx.Tx(ctx).Exec(ctx, `UPDATE organizations SET name = name WHERE id = $1`, orgID)
			return err
		})
		require.ErrorIs(t, err, scopedpostgres.ErrReadOnly, "a read transaction refuses a write before sending it")

		// And on the reader's login with no Store at all, in a READ WRITE
		// transaction so READ ONLY is not what refuses it: the login itself
		// may not assume app_tenant, and app_tenant_read may not write.
		reader, err := pgx.Connect(testCtx, readOnly)
		require.NoError(t, err)
		defer reader.Close(context.Background()) //nolint:errcheck // closing a test connection
		for _, statement := range []string{
			`SELECT set_config('role', 'app_tenant', true)`,
			`SELECT set_config('role', 'app_control_plane', true)`,
		} {
			tx, err := reader.BeginTx(testCtx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
			require.NoError(t, err)
			_, err = tx.Exec(testCtx, statement)
			requireInsufficientPrivilege(t, err, statement)
			require.NoError(t, tx.Rollback(testCtx))
		}
		tx, err := reader.BeginTx(testCtx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
		require.NoError(t, err)
		_, err = tx.Exec(testCtx, `SELECT set_config('role', 'app_tenant_read', true)`)
		require.NoError(t, err, "the reader's login assumes its read role")
		_, err = tx.Exec(testCtx, `UPDATE organizations SET name = name WHERE id = $1`, orgID)
		requireInsufficientPrivilege(t, err, "app_tenant_read wrote in a READ WRITE transaction")
		require.NoError(t, tx.Rollback(testCtx))
	})

	t.Run("the writer's login cannot assume the read role or a cross-tenant one", func(t *testing.T) {
		writer, err := pgx.Connect(testCtx, readWrite)
		require.NoError(t, err)
		defer writer.Close(context.Background()) //nolint:errcheck // closing a test connection
		for _, role := range []string{"app_tenant_read", "app_control_plane", "app_job_worker"} {
			tx, err := writer.Begin(testCtx)
			require.NoError(t, err)
			_, err = tx.Exec(testCtx, `SELECT set_config('role', $1, true)`, role)
			requireInsufficientPrivilege(t, err, role)
			require.NoError(t, tx.Rollback(testCtx))
		}
	})

	t.Run("the logins hold nothing as themselves", func(t *testing.T) {
		for name, connection := range map[string]string{"read-only": readOnly, "read-write": readWrite} {
			conn, err := pgx.Connect(testCtx, connection)
			require.NoError(t, err, name)
			// The bare login: whatever role the session defaults to, dropped.
			_, err = conn.Exec(testCtx, `SET ROLE NONE`)
			require.NoError(t, err, name)
			var count int
			err = conn.QueryRow(testCtx, `SELECT count(*) FROM organizations`).Scan(&count)
			requireInsufficientPrivilege(t, err, "the %s login read a table as itself", name)
			require.NoError(t, conn.Close(testCtx))
		}
	})
}
