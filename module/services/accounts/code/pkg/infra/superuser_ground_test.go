//go:build !pure

package infra_test

import (
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"accounts/internal/testdb"
	"accounts/pkg/infra"
)

// superuserGround is where a refusal only a superuser can arrange is arranged
// and judged: a database, a superuser's connection to it, and the three
// capabilities the service opens there, each on a correctly provisioned login.
//
// A grant on the system catalog or on a parameter is the server's superuser's
// to make. Nothing the service opens is that superuser, on either ground: the
// arrangement is the test's, and the judgement is the production constructor's
// on ordinary logins.
//
// The ground is the store wherever the store's fixture principal is a
// superuser, which it is where the store has a server to itself. On the run
// server a native run shares it is not, and there the ground is a temporary
// server of the test's own (testdb.StartSuperuserServer, a stopgap that says
// what would replace it). Either way the cases run: there is no ground on
// which they are skipped.
type superuserGround struct {
	// where names the ground in a failure.
	where string
	// superuser is the arranging connection.
	superuser string
	// reader, request and controlPlane are the service's capabilities.
	reader, request, controlPlane string

	createLogin       func(name string, roles ...string) (string, error)
	createReaderLogin func(name, readRole string) (string, error)
}

var (
	groundOnce   sync.Once
	ground       superuserGround
	groundErr    error
	groundServer *testdb.SuperuserServer
)

// theSuperuserGround resolves the ground once for the package's run. A ground
// that cannot be had fails the case that asked for it.
func theSuperuserGround(t *testing.T) superuserGround {
	t.Helper()
	groundOnce.Do(func() { ground, groundErr = resolveSuperuserGround(t) })
	require.NoError(t, groundErr)
	t.Logf("arranged by a superuser on %s", ground.where)
	return ground
}

func resolveSuperuserGround(t *testing.T) (superuserGround, error) {
	t.Helper()
	fixture, err := testdb.FixtureConnection(testCtx)
	if err != nil {
		return superuserGround{}, err
	}
	conn, err := pgx.Connect(testCtx, fixture)
	if err != nil {
		return superuserGround{}, fmt.Errorf("connect as the store's fixture principal: %w", err)
	}
	defer conn.Close(testCtx) //nolint:errcheck // closing a test fixture connection
	var principal string
	var superuser bool
	if err := conn.QueryRow(testCtx, `
		SELECT role.rolname::text, role.rolsuper
		FROM pg_catalog.pg_roles role WHERE role.rolname = current_user`).Scan(&principal, &superuser); err != nil {
		return superuserGround{}, err
	}
	if superuser {
		return superuserGround{
			where:        fmt.Sprintf("the store, whose fixture principal %q is a superuser", principal),
			superuser:    fixture,
			reader:       storeSecret(t, "read-only-connection"),
			request:      storeSecret(t, "read-write-connection"),
			controlPlane: storeSecret(t, "control-plane-connection"),
			createLogin: func(name string, roles ...string) (string, error) {
				return testdb.CreateLogin(testCtx, name, roles...)
			},
			createReaderLogin: func(name, readRole string) (string, error) {
				return testdb.CreateReaderLogin(testCtx, name, readRole)
			},
		}, nil
	}
	server, err := testdb.StartSuperuserServer(testCtx)
	if err != nil {
		return superuserGround{}, fmt.Errorf("the store's fixture principal %q is not a superuser, and no temporary server could stand in: %w", principal, err)
	}
	groundServer = server
	return superuserGround{
		where:        fmt.Sprintf("a temporary server, because the store's fixture principal %q is not a superuser", principal),
		superuser:    server.AdminConnection(),
		reader:       server.Reader,
		request:      server.Request,
		controlPlane: server.ControlPlane,
		createLogin: func(name string, roles ...string) (string, error) {
			return server.CreateLogin(testCtx, name, roles...)
		},
		createReaderLogin: func(name, readRole string) (string, error) {
			return server.CreateReaderLogin(testCtx, name, readRole)
		},
	}, nil
}

// releaseSuperuserGround stops the temporary server, if the run started one.
func releaseSuperuserGround() {
	if groundServer == nil {
		return
	}
	if err := groundServer.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "stop the temporary superuser server: %v\n", err)
	}
}

// asSuperuser runs statements as the ground's superuser.
func (g superuserGround) asSuperuser(t *testing.T, statements ...string) {
	t.Helper()
	asStorePrincipal(t, g.superuser, statements...)
}

// holds reports what a has_*_privilege query, asked by the superuser, says.
func (g superuserGround) holds(t *testing.T, query string, args ...any) bool {
	t.Helper()
	conn, err := pgx.Connect(testCtx, g.superuser)
	require.NoError(t, err)
	defer conn.Close(testCtx) //nolint:errcheck // closing a test fixture connection
	var holds bool
	require.NoError(t, conn.QueryRow(testCtx, query, args...).Scan(&holds))
	return holds
}

// open opens the production store on the ground with the given capabilities,
// and closes one that opened.
func (g superuserGround) open(reader, request, controlPlane string) error {
	store, err := infra.NewPostgresStoreWithCapabilities(testCtx, reader, request, controlPlane)
	if err == nil {
		store.Close()
	}
	return err
}
