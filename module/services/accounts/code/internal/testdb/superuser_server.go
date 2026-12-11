package testdb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// A STOPGAP, to be deleted with its one caller (pkg/infra's superuserGround).
//
// A few refusals can only be arranged by a superuser: a grant on the system
// catalog or on a parameter is the server's bootstrap superuser's to make and
// nobody else's. The store's fixture principal (fixture_principal.go) is a
// superuser where the store has a server to itself and is not on the run
// server a native run shares, which gives no principal of a run its
// superuser. Giving a disposable run one is the Postgres agent's to do, and
// until it does, the cases that need one would run nowhere on a native run.
//
// So where the store offers no superuser, those cases run on a PostgreSQL
// server this file starts for them and removes: the machine's own binaries,
// a cluster in a temporary directory, loopback only, with the store baseline's
// application roles and three logins provisioned as the Postgres agent
// provisions the store's (provisionLogin). It does not hold the store's
// schema: what is judged there is what a login was granted on the catalog,
// which no migration changes. It holds the one thing the production
// constructor asks of any database before it judges a login, a table under
// forced row-level security whose policy reads the scope settings, as the
// disposable database of qualification/scopedpools does. Everything that can
// be arranged on the store stays on the store.

const (
	// superuserServerAdmin is the temporary server's bootstrap superuser. It
	// authenticates by trust on loopback, and every other role by password.
	superuserServerAdmin    = "postgres"
	superuserServerDatabase = "superuser_ground"
	// superuserServerMajor is the first major with parameter privileges
	// (GRANT SET ON PARAMETER), which one of the cases grants.
	superuserServerMajor = 15
	superuserServerStart = 2 * time.Minute
)

// storeBaselineRoles are the application roles the store baseline declares and
// the request, control-plane and read-only capabilities name.
var storeBaselineRoles = struct {
	tenant, read string
	crossTenant  []string
}{
	tenant:      "app_tenant",
	read:        "app_tenant_read",
	crossTenant: []string{"app_control_plane", "app_billing_worker", "app_webhook_worker", "app_job_worker"},
}

// SuperuserServer is a temporary PostgreSQL server whose bootstrap superuser
// the test holds.
type SuperuserServer struct {
	bin, root string
	base      url.URL
	env       []string

	// Reader, Request and ControlPlane are the connections of three logins
	// provisioned as the store's own are: what the service opens.
	Reader, Request, ControlPlane string
}

// StartSuperuserServer starts the server and provisions the store baseline's
// roles and logins on it. The caller stops it.
func StartSuperuserServer(ctx context.Context) (_ *SuperuserServer, err error) {
	bin, err := postgresBinaries(ctx)
	if err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp("", "accounts-superuser-server-")
	if err != nil {
		return nil, err
	}
	server := &SuperuserServer{bin: bin, root: root, env: environmentWithoutPostgres()}
	defer func() {
		if err != nil {
			_ = server.Stop()
		}
	}()

	data := filepath.Join(root, "data")
	if err := server.run(ctx, "initdb", "-D", data, "-U", superuserServerAdmin, "-A", "trust", "--no-locale", "--no-sync"); err != nil {
		return nil, err
	}
	// Only the bootstrap superuser is trusted; a login the service opens must
	// authenticate, as it does against the store.
	hba := "host all " + superuserServerAdmin + " 127.0.0.1/32 trust\nhost all all 127.0.0.1/32 scram-sha-256\n"
	if err := os.WriteFile(filepath.Join(data, "pg_hba.conf"), []byte(hba), 0o600); err != nil {
		return nil, err
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, err
	}
	options := fmt.Sprintf("-h 127.0.0.1 -p %d -k '' -c password_encryption=scram-sha-256 -c fsync=off", port)
	if err := server.run(ctx, "pg_ctl", "-D", data, "-l", filepath.Join(root, "server.log"), "-o", options,
		"-t", strconv.Itoa(int(superuserServerStart.Seconds())), "-w", "start"); err != nil {
		return nil, fmt.Errorf("%w\n%s", err, server.log())
	}
	server.base = url.URL{
		Scheme: "postgres", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		Path: "/" + superuserServerDatabase, RawQuery: "sslmode=disable",
	}
	if err := server.run(ctx, "createdb", "-h", "127.0.0.1", "-p", strconv.Itoa(port), "-U", superuserServerAdmin, superuserServerDatabase); err != nil {
		return nil, err
	}
	if err := server.provision(ctx); err != nil {
		return nil, err
	}
	return server, nil
}

// provision makes the server hold what the store baseline and the Postgres
// agent give the store's database: the application roles, TEMPORARY revoked
// from PUBLIC, and a read-only, a request and a control-plane login.
func (s *SuperuserServer) provision(ctx context.Context) error {
	admin, err := pgx.Connect(ctx, s.AdminConnection())
	if err != nil {
		return fmt.Errorf("connect as the temporary server's superuser: %w", err)
	}
	defer admin.Close(context.WithoutCancel(ctx)) //nolint:errcheck // closing a fixture connection
	var major int
	if err := admin.QueryRow(ctx, `SELECT current_setting('server_version_num')::int / 10000`).Scan(&major); err != nil {
		return err
	}
	if major < superuserServerMajor {
		return fmt.Errorf("the PostgreSQL under %s is major %d, and a parameter privilege needs %d or later", s.bin, major, superuserServerMajor)
	}
	statements := []string{`REVOKE TEMPORARY ON DATABASE ` + superuserServerDatabase + ` FROM PUBLIC`}
	for _, role := range append([]string{storeBaselineRoles.tenant}, storeBaselineRoles.crossTenant...) {
		statements = append(statements, `CREATE ROLE `+role+` NOLOGIN`)
	}
	// A declared runtime read-only role, as the Postgres agent creates one.
	statements = append(statements, `CREATE ROLE `+storeBaselineRoles.read+` NOLOGIN NOINHERIT`)
	// One tenant-scoped table: the constructor refuses a database in which no
	// policy reads the scope settings the request pools bind.
	statements = append(statements,
		`CREATE TABLE public.organization_members (org_id uuid, user_id uuid, role text)`,
		`ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE public.organization_members FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY request_scope ON public.organization_members TO `+storeBaselineRoles.read+`, `+storeBaselineRoles.tenant+`
			USING (org_id::text = current_setting('codefly.current_tenant_id', true)
			   AND user_id::text = current_setting('codefly.current_user_id', true))`,
		`CREATE POLICY control_scope ON public.organization_members TO `+storeBaselineRoles.crossTenant[0]+` USING (true)`,
		`GRANT SELECT ON public.organization_members TO `+storeBaselineRoles.read+`, `+storeBaselineRoles.tenant+`, `+storeBaselineRoles.crossTenant[0],
	)
	for _, statement := range statements {
		if _, err := admin.Exec(ctx, statement); err != nil {
			return fmt.Errorf("provision the temporary server: %s: %w", statement, err)
		}
	}
	if s.Reader, err = s.CreateReaderLogin(ctx, "ground_reader", storeBaselineRoles.read); err != nil {
		return err
	}
	if s.Request, err = s.CreateLogin(ctx, "ground_request", storeBaselineRoles.tenant); err != nil {
		return err
	}
	s.ControlPlane, err = s.CreateLogin(ctx, "ground_control_plane", storeBaselineRoles.crossTenant...)
	return err
}

// AdminConnection is the bootstrap superuser's connection.
func (s *SuperuserServer) AdminConnection() string {
	connection := s.base
	connection.User = url.User(superuserServerAdmin)
	return connection.String()
}

// CreateLogin is CreateLogin on this server.
func (s *SuperuserServer) CreateLogin(ctx context.Context, name string, roles ...string) (string, error) {
	return provisionLogin(ctx, s.AdminConnection(), s.passwordConnection(), name, true, roles...)
}

// CreateReaderLogin is CreateReaderLogin on this server.
func (s *SuperuserServer) CreateReaderLogin(ctx context.Context, name, readRole string) (string, error) {
	return provisionLogin(ctx, s.AdminConnection(), s.passwordConnection(), name, false, readRole)
}

// passwordConnection has the shape of a password-authenticated connection to
// this server, which provisionLogin builds a login's own from.
func (s *SuperuserServer) passwordConnection() string {
	connection := s.base
	connection.User = url.UserPassword("login", "password")
	return connection.String()
}

// Stop stops the server and removes its cluster.
func (s *SuperuserServer) Stop() error {
	var stopErr error
	data := filepath.Join(s.root, "data")
	if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		stopErr = s.run(ctx, "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop")
	}
	return errors.Join(stopErr, os.RemoveAll(s.root))
}

func (s *SuperuserServer) run(ctx context.Context, program string, args ...string) error {
	cmd := exec.CommandContext(ctx, filepath.Join(s.bin, program), args...)
	cmd.Env = s.env
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w\n%s", program, strings.Join(args, " "), err, output.String())
	}
	return nil
}

func (s *SuperuserServer) log() string {
	raw, _ := os.ReadFile(filepath.Join(s.root, "server.log"))
	return string(raw)
}

// postgresBinaries is the directory of the machine's PostgreSQL server
// binaries, as its own pg_config reports it. Nothing is assumed about where
// that is, and a machine without one is told what the cases need rather than
// passing without them.
func postgresBinaries(ctx context.Context) (string, error) {
	const need = "the refusals only a superuser can arrange run on a temporary PostgreSQL server where the store offers no superuser, " +
		"which takes the server binaries (initdb, pg_ctl, postgres, createdb) of PostgreSQL 15 or later, found through pg_config on PATH"
	config, err := exec.LookPath("pg_config")
	if err != nil {
		return "", fmt.Errorf("%s: %w", need, err)
	}
	cmd := exec.CommandContext(ctx, config, "--bindir")
	cmd.Env = environmentWithoutPostgres()
	raw, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %s --bindir: %w", need, config, err)
	}
	bin := strings.TrimSpace(string(raw))
	for _, program := range []string{"initdb", "pg_ctl", "postgres", "createdb"} {
		if _, err := os.Stat(filepath.Join(bin, program)); err != nil {
			return "", fmt.Errorf("%s: %w", need, err)
		}
	}
	return bin, nil
}

// environmentWithoutPostgres is this process's environment without the
// variables libpq and the server tools read, so nothing a developer exported
// for another database reaches the temporary one.
func environmentWithoutPostgres() []string {
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "PG") {
			env = append(env, entry)
		}
	}
	return env
}

func freeLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close() //nolint:errcheck // a reservation, released for the server to bind
	return listener.Addr().(*net.TCPAddr).Port, nil
}
