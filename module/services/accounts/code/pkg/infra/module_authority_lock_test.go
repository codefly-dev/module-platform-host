package infra

import (
	"accounts/pkg/jobs"
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

type authorityLockExecutor struct {
	QueryExecutor
	locks int
}

func (e *authorityLockExecutor) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	e.locks++
	return pgconn.CommandTag{}, nil
}
func TestInstallationJobEffectReusesOnlyExactHeldAuthority(t *testing.T) {
	held := jobs.ModuleAuthority{PrincipalID: "principal", OrganizationID: "org", InstallationID: "installation", InstallationRevision: 2, BindingID: "binding"}
	use := &moduleAuthorityUse{installations: map[string]jobs.ModuleAuthority{held.InstallationID: held}}
	ctx := context.WithValue(context.Background(), moduleAuthorityUseKey{}, use)
	executor := &authorityLockExecutor{}
	raw, err := json.Marshal(held.Attributes())
	require.NoError(t, err)
	require.NoError(t, lockModuleJobAuthority(ctx, executor, raw))
	require.Zero(t, executor.locks, "a second connection must not queue behind a writer waiting on our own fence")
	for _, key := range []string{"codefly.principal_id", "codefly.organization_id", "codefly.installation_id", "codefly.installation_revision", "codefly.binding_id"} {
		attrs := held.Attributes()
		attrs[key] = "different"
		raw, err = json.Marshal(attrs)
		require.NoError(t, err)
		require.NoError(t, lockModuleJobAuthority(ctx, executor, raw))
	}
	require.Equal(t, 5, executor.locks, "a different decision cannot borrow a lock")
	raw, err = json.Marshal(held.Attributes())
	require.NoError(t, err)
	require.NoError(t, lockModuleJobAuthority(context.Background(), executor, raw))
	require.Equal(t, 6, executor.locks)
}

// A fence the library ended — its caller's context ended, so the held
// transaction rolled back and its locks went with it — lends its lock to
// nothing: the enqueue takes the lock itself, and the fence is refused, as
// one the module released is.
func TestAnEndedFenceLendsNoLock(t *testing.T) {
	held := jobs.ModuleAuthority{PrincipalID: "principal", OrganizationID: "org", InstallationID: "installation", InstallationRevision: 2, BindingID: "binding"}
	fenced, end := context.WithCancel(context.Background())
	use := &moduleAuthorityUse{fenced: fenced, installations: map[string]jobs.ModuleAuthority{held.InstallationID: held}}
	ctx := context.WithValue(context.Background(), moduleAuthorityUseKey{}, use)
	raw, err := json.Marshal(held.Attributes())
	require.NoError(t, err)

	executor := &authorityLockExecutor{}
	require.NoError(t, lockModuleJobAuthority(ctx, executor, raw))
	require.Zero(t, executor.locks, "a live fence lends its lock")

	end()
	require.NoError(t, lockModuleJobAuthority(ctx, executor, raw))
	require.Equal(t, 1, executor.locks, "an ended fence holds no lock, so the enqueue takes its own")

	_, _, err = (&PostgresStore{}).BeginModuleAuthorityUse(ctx)
	require.ErrorIs(t, err, errModuleAuthorityFenceEnded)
	_, err = (&PostgresStore{}).LiveModuleAuthority(ctx, "principal", "org", "installation")
	require.ErrorIs(t, err, errModuleAuthorityFenceEnded)
}
