package infra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"accounts/pkg/auth"
	"accounts/pkg/infra/storetx"

	codefly "github.com/codefly-dev/sdk-go"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/core/wool"

	"github.com/jackc/pgx/v5/pgxpool"

	"accounts/pkg/business"
)

type Close func()

type PostgresStore struct {
	Close
	// sessions is the request login's session-lease pool, opened by
	// service-postgres OpenPool: the connection a delegation subscription
	// LISTENs on for its whole life, and the database/sql transactions the
	// effect-receipts SDK owns. It binds no tenant and assumes no role; nothing
	// reads or writes a table through it outside those two seams.
	sessions *pgxpool.Pool
	// requests is the request boundary, opened by service-postgres from the
	// read-only and read-write capabilities. WithOrgTx, WithUserTx and
	// As(identity).Within write through it as app_tenant; WithOrgReadSnapshot
	// and the source-read snapshot read through it as app_tenant_read, on the
	// read-only login, at REPEATABLE READ. Each transaction carries the
	// Binding a Capability states; the Store refuses a call that has none.
	requests *scopedpostgres.Store
	// scopedReads is the same boundary for readAs, the verified-identity
	// reads (memberships, Work Context authority) that bind a tenant and a
	// user together. They are deliberately a separate Store: a request write
	// transaction binds its org alone and cannot carry them, so they read in
	// a transaction of their own, which the request Store's nesting refusal
	// would otherwise refuse inside WithOrgTx.
	scopedReads *scopedpostgres.Store
	// The control-plane capabilities: the control-plane login as
	// app_control_plane, every tenant and user setting cleared. Each kind of
	// control-plane transaction has a capability of its own, so a transaction
	// of one kind opened inside another of a different kind is a separate
	// transaction on a separate capability, as it was on main, and one of the
	// same kind joins its caller's (withControlPlaneTx says which is which).
	//
	// controlPlane runs the writes at the database default isolation
	// (WithControlPlane), with app_job_worker declared so the installation
	// paths can enqueue a tenant's job in the same transaction (AsRole).
	controlPlane *scopedpostgres.Maintenance
	// controlPlaneRead runs the reads, READ ONLY at REPEATABLE READ
	// (WithControlPlaneReadSnapshot and every read-only control-plane
	// transaction).
	controlPlaneRead *scopedpostgres.Maintenance
	// controlPlaneSerializable runs the SERIALIZABLE writes (registration,
	// bootstrap, the authority core's lifecycle).
	controlPlaneSerializable *scopedpostgres.Maintenance
	// controlPlaneIndependent runs, at READ COMMITTED whatever the database
	// default, the writes asked for at that level (audit retention) and the
	// writes that must commit whatever their caller does (a consumed
	// single-use nonce), which never join a caller's transaction.
	controlPlaneIndependent *scopedpostgres.Maintenance
	// authorityUse holds the module-authority fence (Maintenance.Hold) and
	// nothing else. It is separate so concurrent requests cannot exhaust the
	// control-plane connections needed to finish their effects.
	authorityUse *scopedpostgres.Maintenance
	// authorityRead holds the one control-plane transaction an authority
	// question reads through (WithAuthoritySnapshot); it is separate so a
	// question holding one never waits on a control-plane connection another
	// question holds.
	authorityRead *scopedpostgres.Maintenance
}

// beforeConnectHook resolves a fresh password for every pool connection attempt.
// The unscoped request pool uses this pgx hook; every library capability uses
// service-postgres WithAccessTokenProvider and keeps its pools private.
type beforeConnectHook = func(context.Context, *pgx.ConnConfig) error

const scopedBoundaryOperationTimeout = 5 * time.Second

// The Codefly Postgres connection capabilities the served process consumes, each
// a distinct login. The migration owner is none of them: it stays private to the
// store's bootstrap Job.
const (
	readOnlyConnectionKey = "read-only-connection"
	// readWriteConnectionKey is the request login. The store declares app_tenant
	// as its only runtime-read-write role, so this login reaches nothing else.
	readWriteConnectionKey = "read-write-connection"
	// controlPlaneConnectionKey is the login the store declares for cross-tenant
	// work: app_control_plane and the worker roles, never request traffic.
	controlPlaneConnectionKey = "control-plane-connection"
)

func storeConnection(ctx context.Context, key string) (string, error) {
	return codefly.For(ctx).Service("store").Secret("postgres", key)
}

func NewPostgresStore(ctx context.Context) (*PostgresStore, error) {
	w := wool.Get(ctx).In("NewPostgresStore")
	readOnlyConnection, err := storeConnection(ctx, readOnlyConnectionKey)
	if err != nil {
		return nil, w.Wrapf(err, "failed to get read-only connection string")
	}
	readWriteConnection, err := storeConnection(ctx, readWriteConnectionKey)
	if err != nil {
		return nil, w.Wrapf(err, "failed to get read-write connection string")
	}
	controlPlaneConnection, err := storeConnection(ctx, controlPlaneConnectionKey)
	if err != nil {
		return nil, w.Wrapf(err, "failed to get control-plane connection string")
	}

	store, err := NewPostgresStoreWithCapabilities(ctx, readOnlyConnection, readWriteConnection, controlPlaneConnection)
	if err != nil {
		return nil, err
	}
	// A store behind this binary, or mid-migration, is refused by name before
	// any query can fail on a column it does not have yet. This is the served
	// process's assembly: the capability constructor above is also given
	// hand-built databases by qualification fixtures that carry no ledger.
	if err := controlPlaneSchemaVersion(ctx, store.controlPlane); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

// closers closes, in reverse order, what a constructor opened before it failed
// or when the store closes.
type closers []func()

func (c *closers) add(close func()) { *c = append(*c, close) }

func (c closers) close() {
	for i := len(c) - 1; i >= 0; i-- {
		c[i]()
	}
}

// NewPostgresStoreWithCapabilities composes the production boundary from
// the three connection capabilities the store projects. Every transaction the
// module opens is opened by service-postgres:
//
//   - the request Store (read-only and read-write logins) binds a tenant or a
//     user per transaction from a Capability, as app_tenant_read for a read
//     and app_tenant for a write;
//   - the control-plane Maintenances run cross-tenant work as
//     app_control_plane on the control-plane login, with every request setting
//     cleared.
//
// Each library pool runs this module's own login judgement on every new
// connection and every checkout (WithConnectionPolicies,
// WithMaintenanceConnectionPolicy), so a login that reaches more than the
// store declares for it is refused, by the judgement that names the role,
// attribute or grant, at startup and after it. Startup also refuses a
// control-plane capability that shares a login with either other capability,
// and VerifyRoles proves each request login can assume its role.
//
// Beside them, OpenPool opens the request login's session leases (see
// PostgresStore.sessions): no transaction a Store method runs is opened there.
func NewPostgresStoreWithCapabilities(ctx context.Context, readOnlyConnection, readWriteConnection, controlPlaneConnection string) (_ *PostgresStore, err error) {
	w := wool.Get(ctx).In("NewPostgresStoreWithCapabilities")
	var opened closers
	defer func() {
		if err != nil {
			opened.close()
		}
	}()

	// Every boundary resolves the rotating credential for its physical login.
	// A nil provider preserves local passwords embedded in the capability URLs.
	provider := tokenFileAccessTokenProvider()

	readerConfig, err := configureConnection(readOnlyConnection, accessTokenBeforeConnect(provider))
	if err != nil {
		return nil, w.Wrapf(err, "failed to parse read-only connection string")
	}
	requestConfig, err := configureConnection(readWriteConnection, accessTokenBeforeConnect(provider))
	if err != nil {
		return nil, w.Wrapf(err, "failed to parse read-write connection string")
	}
	controlPlaneConfig, err := configureConnection(controlPlaneConnection, accessTokenBeforeConnect(provider))
	if err != nil {
		return nil, w.Wrapf(err, "failed to parse control-plane connection string")
	}
	if err := requireDistinctControlPlaneLogin(readerConfig, requestConfig, controlPlaneConfig); err != nil {
		return nil, err
	}

	// The control plane opens first: it is the capability that reads the
	// catalog. Its login is judged on a connection of its own before any
	// Maintenance opens, so a misprovisioned control-plane login is reported
	// by the judgement that names the role, attribute or grant it reaches too
	// far with, rather than by the library's own qualification, which can only
	// say that it failed.
	if err := judgeLogin(ctx, controlPlaneConnection, provider, requireControlPlaneLoginAuthority); err != nil {
		return nil, err
	}
	controlPlane, err := openControlPlane(ctx, controlPlaneConnection, provider)
	if err != nil {
		return nil, err
	}
	opened.add(controlPlane.close)

	// And the database judges by the settings this process can bind. A catalog
	// and a binary that disagree about the two names do not fail: every scoped
	// read is empty and every scoped write fails its WITH CHECK, silently.
	if err := withMaintenanceRead(ctx, controlPlane.read, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
		return requireCatalogReadsScopeSettings(ctx, tx)
	}); err != nil {
		return nil, err
	}

	// Both request logins are judged before the request boundary opens, each
	// by the judgement that names the role, attribute or grant it reaches too
	// far with: the library's restricted-session check, which runs first on
	// every pool connection, can only report that the session failed it. The
	// request login's judgement runs on the first session lease, the reader's
	// on a connection of its own.
	sessions, err := openSessionLeases(ctx, readWriteConnection, provider)
	if err != nil {
		return nil, err
	}
	opened.add(sessions.Close)
	if err := judgeLogin(ctx, readOnlyConnection, provider, readerConnectionPolicy); err != nil {
		return nil, err
	}

	requests, closeRequests, err := openRequestStore(ctx, readOnlyConnection, readWriteConnection, provider, true)
	if err != nil {
		return nil, w.Wrapf(err, "failed to open the request Postgres boundary")
	}
	opened.add(closeRequests)
	scopedReads, closeScopedReads, err := openRequestStore(ctx, readOnlyConnection, readWriteConnection, provider, false)
	if err != nil {
		return nil, w.Wrapf(err, "failed to open the scoped-read Postgres boundary")
	}
	opened.add(closeScopedReads)

	store := &PostgresStore{
		sessions:    sessions,
		requests:    requests,
		scopedReads: scopedReads,
	}
	controlPlane.assign(store)
	store.Close = opened.close
	return store, nil
}

// controlPlaneCapabilities are the Maintenances opened on the control-plane
// login, each its own pool.
type controlPlaneCapabilities struct {
	write, read, serializable, independent, authorityUse, authorityRead *scopedpostgres.Maintenance
	closers
}

func (c controlPlaneCapabilities) close() { c.closers.close() }

func (c controlPlaneCapabilities) assign(store *PostgresStore) {
	store.controlPlane = c.write
	store.controlPlaneRead = c.read
	store.controlPlaneSerializable = c.serializable
	store.controlPlaneIndependent = c.independent
	store.authorityUse = c.authorityUse
	store.authorityRead = c.authorityRead
}

// The control-plane login's pools, per replica, at most (pgx opens them
// lazily): the default-isolation writes, the reads, the fence and the
// authority reads keep pgx's default of max(4, NumCPU) each — the three pools
// main opened, with its one control-plane pool split into writes and reads —
// and the SERIALIZABLE and independent writes get a small pool each. With the
// three workers at four each, the login holds at most 4·max(4, NumCPU)+20
// connections per replica (36 at four cores), against 3·max(4, NumCPU)+12 on
// main.
const (
	serializableMaxConnections = 4
	independentMaxConnections  = 4
)

// openControlPlane opens every Maintenance the store runs as
// app_control_plane. Each judges every connection of the control-plane login
// against the roles the store declares for it, and app_job_worker is declared
// on the two that run the installation paths, which switch to it to enqueue
// a tenant's job inside their own transaction.
func openControlPlane(ctx context.Context, connection string, provider scopedpostgres.AccessTokenProvider) (_ controlPlaneCapabilities, err error) {
	var opened controlPlaneCapabilities
	defer func() {
		if err != nil {
			opened.close()
		}
	}()
	// The control-plane capabilities keep whatever application_name the
	// connection carries, as they always have; only the workers label their
	// connections (newWorkerPoolFromURL).
	open := func(purpose string, extra ...scopedpostgres.Option) (*scopedpostgres.Maintenance, error) {
		options := append(controlPlaneOptions(provider, ""), extra...)
		maintenance, closeMaintenance, err := scopedpostgres.OpenMaintenance(ctx, connection, controlPlaneDatabaseRole, options...)
		if err != nil {
			return nil, fmt.Errorf("open the control-plane Postgres capability (%s): %w", purpose, err)
		}
		opened.add(closeMaintenance)
		return maintenance, nil
	}
	if opened.write, err = open("control plane",
		scopedpostgres.WithMaintenanceRoles(jobWorkerDatabaseRole),
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead)); err != nil {
		return opened, err
	}
	if opened.read, err = open("control-plane reads",
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead)); err != nil {
		return opened, err
	}
	if opened.serializable, err = open("serializable",
		scopedpostgres.WithMaintenanceRoles(jobWorkerDatabaseRole),
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead),
		scopedpostgres.WithWriteIsolation(pgx.Serializable),
		scopedpostgres.WithMaxConnections(serializableMaxConnections)); err != nil {
		return opened, err
	}
	if opened.independent, err = open("independent writes",
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead),
		scopedpostgres.WithWriteIsolation(pgx.ReadCommitted),
		scopedpostgres.WithMaxConnections(independentMaxConnections)); err != nil {
		return opened, err
	}
	if opened.authorityUse, err = open("authority fence"); err != nil {
		return opened, err
	}
	if opened.authorityRead, err = open("authority read",
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead)); err != nil {
		return opened, err
	}
	return opened, nil
}

// controlPlaneOptions are the options every Maintenance on the control-plane
// login opens with: its transport and credential, this module's per-connection
// judgement of the login, the label that names it in pg_stat_activity when it
// has one, and the refusal of a transaction opened inside another of the same
// capability.
func controlPlaneOptions(provider scopedpostgres.AccessTokenProvider, applicationName string) []scopedpostgres.Option {
	options := []scopedpostgres.Option{
		scopedpostgres.WithScopeSettings(TenantScopeSetting, UserScopeSetting),
		scopedpostgres.WithTenantSettingAliases(LegacyTenantScopeSetting),
		scopedpostgres.WithUserSettingAliases(LegacyUserScopeSetting),
		scopedpostgres.WithMaintenanceConnectionPolicy(oncePerConnection(requireControlPlaneLoginAuthority)),
		scopedpostgres.WithoutNestedTransactions(),
	}
	if applicationName != "" {
		options = append(options, scopedpostgres.WithApplicationName(applicationName))
	}
	if provider != nil {
		options = append(options, scopedpostgres.WithAccessTokenProvider(provider))
	}
	return options
}

// judgedKey marks, on a physical connection, that oncePerConnection's policy
// admitted it.
const judgedKey = "accounts.login-judged"

// oncePerConnection runs policy once per physical connection: on the
// connection's first boundary, which is its connect, and not again at each
// checkout. The control-plane login's judgement reads the whole catalog, and a
// control-plane transaction is on the path of every authority question, so it
// is judged when a connection is made — as it always was — rather than once per
// transaction. A connection the policy refuses is destroyed, so it is never
// marked.
func oncePerConnection(policy scopedpostgres.ConnectionPolicy) scopedpostgres.ConnectionPolicy {
	return func(ctx context.Context, conn *pgx.Conn) error {
		data := conn.PgConn().CustomData()
		if judged, _ := data[judgedKey].(bool); judged {
			return nil
		}
		if err := policy(ctx, conn); err != nil {
			return err
		}
		data[judgedKey] = true
		return nil
	}
}

// requestRoles are the roles the request Store assumes: the read role on the
// read-only login, which the store declares in runtime-read-only-roles, and
// app_tenant on the read-write login. The module has one mode; it is
// Privileged because no store policy reads the library's principal.
var requestRoles = scopedpostgres.Roles{
	PrivilegedRead:  tenantReadDatabaseRole,
	PrivilegedWrite: tenantDatabaseRole,
}

// requestPrincipal is the principal every request Binding names. The
// policies read the tenant and the user the Binding's RequestScope binds,
// never the library's principal, reach or actor settings.
const requestPrincipal = "service:accounts"

// requestReach is the one scope a request Binding reaches. No store policy
// reads it; the library requires one.
var requestReach = []string{"accounts"}

// refuseUnbound is the request Store's Binder: every request transaction
// carries a Capability the store minted for the scope its caller was
// admitted to, and a call that carries none is refused rather than bound to
// anything.
var refuseUnbound = scopedpostgres.BinderFunc(func(context.Context) (scopedpostgres.Binding, error) {
	return scopedpostgres.Binding{}, scopedpostgres.ErrNoBinding
})

// openRequestStore validates this module's transport policy, then opens the
// request boundary through service-postgres and proves each login can assume
// its role.
func openRequestStore(ctx context.Context, readOnlyConnection, readWriteConnection string, provider scopedpostgres.AccessTokenProvider, rejectNested bool) (*scopedpostgres.Store, func(), error) {
	if ctx == nil {
		return nil, nil, errors.New("scoped Postgres context is required")
	}
	if strings.TrimSpace(readOnlyConnection) == "" || strings.TrimSpace(readWriteConnection) == "" {
		return nil, nil, errors.New("distinct read-only and read-write Postgres connections are required")
	}
	profile, err := DatabaseTransportProfile()
	if err != nil {
		return nil, nil, err
	}
	readerConfig, err := parseDatabaseTransport(readOnlyConnection, profile, provider != nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse read-only Postgres capability: %w", err)
	}
	writerConfig, err := parseDatabaseTransport(readWriteConnection, profile, provider != nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse read-write Postgres capability: %w", err)
	}
	if profile == "local-identity-proxy" && readerConfig.ConnConfig.Host == writerConfig.ConnConfig.Host {
		return nil, nil, errors.New("reader and writer require distinct private identity sockets")
	}
	options := []scopedpostgres.Option{
		// The two names the policies read, from the same two constants the
		// hand-written SQL in this package names them from, and the two
		// retired names migration 66's predicates still read behind them for
		// the length of the compatibility window: the library binds all four
		// in one statement, the retired ones to the same values.
		scopedpostgres.WithScopeSettings(TenantScopeSetting, UserScopeSetting),
		scopedpostgres.WithTenantSettingAliases(LegacyTenantScopeSetting),
		scopedpostgres.WithUserSettingAliases(LegacyUserScopeSetting),
		scopedpostgres.WithOperationTimeout(scopedBoundaryOperationTimeout),
		// Every read is one snapshot: WithOrgReadSnapshot and the source-read
		// snapshot depend on it, and a read-only transaction pays nothing for it.
		scopedpostgres.WithReadIsolation(pgx.RepeatableRead),
		// service-postgres judges both pools on every new physical connection
		// and again on every checkout: it refuses a session whose login, or
		// any role it can reach, is a superuser or holds BYPASSRLS,
		// CREATEROLE, CREATEDB or REPLICATION, owns the database, or can reach
		// one of the cross-tenant roles named here. A missing role fails
		// closed.
		scopedpostgres.WithRestrictedSession(controlPlaneLoginRoles...),
		// And this module's own judgement runs on the same two boundaries, so
		// the classes the restricted-session policy does not cover — ownership
		// of a relation, schema or function, excess grants, SECURITY DEFINER
		// grants, sequence and parameter privileges, default ACLs — are judged
		// per connection and per checkout. The reader may hold at most its one
		// read role; the writer authenticates as the request login and is
		// judged exactly as the request login is.
		scopedpostgres.WithConnectionPolicies(readerConnectionPolicy, writerConnectionPolicy),
	}
	if rejectNested {
		options = append(options, scopedpostgres.WithoutNestedTransactions())
	}
	if provider != nil {
		options = append(options, scopedpostgres.WithAccessTokenProvider(provider))
	}
	store, closeStore, err := scopedpostgres.OpenStore(ctx, readOnlyConnection, readWriteConnection, refuseUnbound, requestRoles, options...)
	if err != nil {
		return nil, nil, err
	}
	if err := store.VerifyRoles(ctx); err != nil {
		closeStore()
		return nil, nil, err
	}
	return store, closeStore, nil
}

// openSessionLeases opens the request login's session-lease pool through
// service-postgres OpenPool, with the module's transport validation and the
// rotating credential, and judges its first connection as every request
// connection is judged: the request login reaching anything beyond
// app_tenant fails startup.
func openSessionLeases(ctx context.Context, readWriteConnection string, provider scopedpostgres.AccessTokenProvider) (*pgxpool.Pool, error) {
	if _, err := configureConnection(readWriteConnection, accessTokenBeforeConnect(provider)); err != nil {
		return nil, fmt.Errorf("parse read-write Postgres capability: %w", err)
	}
	options := []scopedpostgres.Option{
		scopedpostgres.WithOperationTimeout(scopedBoundaryOperationTimeout),
	}
	if provider != nil {
		options = append(options, scopedpostgres.WithAccessTokenProvider(provider))
	}
	pool, closePool, err := scopedpostgres.OpenPool(ctx, readWriteConnection, scopedpostgres.ConnectionProfile{}, options...)
	if err != nil {
		return nil, fmt.Errorf("open the request login's session leases: %w", err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		closePool()
		return nil, fmt.Errorf("open the request login's session leases: %w", err)
	}
	err = requireRequestLoginAuthority(ctx, conn.Conn())
	conn.Release()
	if err != nil {
		closePool()
		return nil, err
	}
	return pool, nil
}

// judgeLogin judges a capability's login on one connection of its own, opened
// by the library's plain pool with that capability's credential and transport,
// and closed again. It runs before the capability's own pools open, so a
// misprovisioned login is refused by the module's judgement, which names what
// it reaches too far with; the library's checks, which run first on every
// pool connection, can only report that the session failed them.
func judgeLogin(ctx context.Context, connection string, provider scopedpostgres.AccessTokenProvider, policy scopedpostgres.ConnectionPolicy) error {
	options := []scopedpostgres.Option{
		scopedpostgres.WithOperationTimeout(scopedBoundaryOperationTimeout),
		scopedpostgres.WithMaxConnections(1),
	}
	if provider != nil {
		options = append(options, scopedpostgres.WithAccessTokenProvider(provider))
	}
	pool, closePool, err := scopedpostgres.OpenPool(ctx, connection, scopedpostgres.ConnectionProfile{}, options...)
	if err != nil {
		return fmt.Errorf("open Postgres connection: %w", err)
	}
	defer closePool()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("open Postgres connection: %w", err)
	}
	defer conn.Release()
	return policy(ctx, conn.Conn())
}

// withMaintenanceRead runs fn in one read transaction of maintenance.
func withMaintenanceRead(ctx context.Context, maintenance *scopedpostgres.Maintenance, fn func(context.Context, scopedpostgres.ReadTx) error) error {
	if maintenance == nil {
		return errors.New("control-plane Postgres capability is unavailable")
	}
	reader, err := maintenance.Reader(ctx)
	if err != nil {
		return err
	}
	return reader.InTransaction(ctx, fn)
}

// requireDistinctControlPlaneLogin refuses a control-plane capability that
// authenticates as the request login or the reader. Behind a local identity
// proxy the socket is the identity, so the control plane also needs a socket of
// its own.
func requireDistinctControlPlaneLogin(reader, request, controlPlane *pgxpool.Config) error {
	others := []struct {
		name   string
		config *pgxpool.Config
	}{{"request", request}, {"read-only", reader}}
	for _, other := range others {
		if other.config.ConnConfig.User == controlPlane.ConnConfig.User {
			return fmt.Errorf("%s and control-plane Postgres capabilities must use distinct logins; both authenticate as %q", other.name, controlPlane.ConnConfig.User)
		}
	}
	profile, err := DatabaseTransportProfile()
	if err != nil {
		return err
	}
	if profile != "local-identity-proxy" {
		return nil
	}
	for _, other := range others {
		if other.config.ConnConfig.Host == controlPlane.ConnConfig.Host {
			return fmt.Errorf("%s and control-plane require distinct private identity sockets", other.name)
		}
	}
	return nil
}

// controlPlaneLoginRoles are the roles the store declares for its control-plane
// login: app_control_plane and the three worker roles.
var controlPlaneLoginRoles = []string{
	controlPlaneDatabaseRole,
	billingWorkerDatabaseRole,
	webhookProjectionDatabaseRole,
	jobWorkerDatabaseRole,
}

// loginRolesQuery returns one row per role the session's login can reach — the
// login included — with every attribute and ownership that would let a session
// holding that role skip or rewrite RLS. A role counts as reachable if any
// chain of membership edges leads to it, whatever each membership's INHERIT or
// SET option, and also wherever pg_has_role says the login holds it, through
// inherited privileges (USAGE) or any membership (MEMBER). pg_has_role also sees
// the memberships no pg_auth_members edge records: a superuser holds every
// role, and owning a database makes a role an implicit member of
// pg_database_owner, which owns the public schema on PostgreSQL 15 and later.
const loginRolesQuery = `
	WITH RECURSIVE reachable(oid) AS (
		SELECT role.oid
		FROM pg_catalog.pg_roles role
		WHERE role.rolname = session_user
		   OR pg_catalog.pg_has_role(session_user, role.oid, 'USAGE')
		   OR pg_catalog.pg_has_role(session_user, role.oid, 'MEMBER')
		UNION
		SELECT membership.roleid
		FROM pg_catalog.pg_auth_members membership
		JOIN reachable ON membership.member = reachable.oid
	)
	SELECT current_user::text,
	       session_user::text,
	       role.rolname::text,
	       role.rolsuper,
	       role.rolbypassrls,
	       role.rolcreaterole,
	       role.rolcreatedb,
	       role.rolreplication,
	       EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE relowner = role.oid),
	       EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspowner = role.oid),
	       EXISTS (SELECT 1 FROM pg_catalog.pg_proc WHERE proowner = role.oid),
	       EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datdba = role.oid)
	FROM reachable
	JOIN pg_catalog.pg_roles role ON role.oid = reachable.oid
	ORDER BY role.rolname`

// loginPrivilegesQuery returns every privilege the session's login holds on an
// application table, column, sequence or function, on the current database, on
// an application schema or on a server parameter, that none of the roles named
// by $1 holds, and every default-privilege entry that grants to the login or is
// defined for objects it creates. Privileges the login holds through one of $1
// or PUBLIC cancel out, so what remains was granted to the login itself (or to
// a role it reaches). Such a privilege survives `SET ROLE NONE`, and on a table
// without row-level security nothing filters what it reads or writes; a default
// privilege hands one to the login with the next migration. `CREATE` on the
// database or a schema lets the bare login create a schema or table, without
// row-level security, that a request session's search_path resolves an
// unqualified table name to; `TEMPORARY` does the same through pg_temp, which
// is searched first. Only columns with a column-level ACL can hold more than
// their table, so only those are compared column by column.
//
// The system catalog is judged too, wherever something has granted on it: a
// direct `GRANT EXECUTE ON FUNCTION pg_read_file(text)` or `GRANT SELECT ON
// pg_authid` to the login reads the server's files or every role's password
// hash from any session, whatever role it has selected. A catalog relation or
// function whose ACL is still the default (NULL) holds nothing a grant could
// have added — a relation's default is its owner alone, a function's is PUBLIC,
// which every role shares — so only those with an ACL are compared; a catalog
// column is compared, like any other, once it has an ACL of its own. The other
// pg_ schemas and information_schema stay out.
//
// A parameter privilege is judged the same way: `GRANT SET ON PARAMETER` on a
// superuser-only setting such as session_replication_role lets the login switch
// off every trigger, and `GRANT ALTER SYSTEM ON PARAMETER` on one such as
// archive_command has the server run a command of its choosing. Only parameters
// something has granted on have a row in pg_parameter_acl; the rest grant
// nothing to a non-superuser, so only those rows are compared.
//
// The remaining privilege classes are not judged: USAGE on a type, domain,
// language, foreign-data wrapper or foreign server, CREATE on a tablespace, and
// large-object privileges. None reads or writes a tenant row on its own
// (DATABASE_AUTHORITY.md says why for each).
const loginPrivilegesQuery = `
	WITH login AS (
		SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user
	), declared AS (
		SELECT unnest($1::name[]) AS rolname
	), relation AS (
		SELECT rel.oid, rel.relkind, format('%I.%I', namespace.nspname, rel.relname) AS name,
		       namespace.nspname = 'pg_catalog' AS catalog, rel.relacl IS NOT NULL AS granted
		FROM pg_catalog.pg_class rel
		JOIN pg_catalog.pg_namespace namespace ON namespace.oid = rel.relnamespace
		WHERE rel.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
		  AND (namespace.nspname = 'pg_catalog'
		       OR (namespace.nspname <> 'information_schema' AND namespace.nspname NOT LIKE 'pg\_%'))
	)
	SELECT privilege || ' on table ' || relation.name
	FROM relation
	CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) AS privilege
	WHERE relation.relkind <> 'S'
	  AND (NOT relation.catalog OR relation.granted)
	  AND pg_catalog.has_table_privilege(session_user, relation.oid, privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_table_privilege(declared.rolname, relation.oid, privilege))
	UNION ALL
	SELECT privilege || ' on column ' || relation.name || '.' || quote_ident(attribute.attname)
	FROM relation
	JOIN pg_catalog.pg_attribute attribute ON attribute.attrelid = relation.oid
	CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS privilege
	WHERE relation.relkind <> 'S'
	  AND attribute.attnum > 0
	  AND NOT attribute.attisdropped
	  AND attribute.attacl IS NOT NULL
	  AND pg_catalog.has_column_privilege(session_user, relation.oid, attribute.attnum, privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_column_privilege(declared.rolname, relation.oid, attribute.attnum, privilege))
	UNION ALL
	SELECT privilege || ' on sequence ' || relation.name
	FROM relation
	CROSS JOIN unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) AS privilege
	WHERE relation.relkind = 'S'
	  AND pg_catalog.has_sequence_privilege(session_user, relation.oid, privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_sequence_privilege(declared.rolname, relation.oid, privilege))
	UNION ALL
	SELECT 'EXECUTE on function ' || format('%I.%I', namespace.nspname, proc.proname)
	       || '(' || pg_catalog.pg_get_function_identity_arguments(proc.oid) || ')'
	FROM pg_catalog.pg_proc proc
	JOIN pg_catalog.pg_namespace namespace ON namespace.oid = proc.pronamespace
	WHERE (   (namespace.nspname = 'pg_catalog' AND proc.proacl IS NOT NULL)
	       OR (namespace.nspname <> 'information_schema' AND namespace.nspname NOT LIKE 'pg\_%'))
	  AND pg_catalog.has_function_privilege(session_user, proc.oid, 'EXECUTE')
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_function_privilege(declared.rolname, proc.oid, 'EXECUTE'))
	UNION ALL
	SELECT privilege || ' on database ' || quote_ident(current_database())
	FROM unnest(ARRAY['CREATE', 'TEMPORARY']) AS privilege
	WHERE pg_catalog.has_database_privilege(session_user, current_database(), privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_database_privilege(declared.rolname, current_database(), privilege))
	UNION ALL
	SELECT privilege || ' on schema ' || quote_ident(namespace.nspname)
	FROM pg_catalog.pg_namespace namespace
	CROSS JOIN unnest(ARRAY['CREATE', 'USAGE']) AS privilege
	WHERE namespace.nspname <> 'information_schema'
	  AND namespace.nspname NOT LIKE 'pg\_%'
	  AND pg_catalog.has_schema_privilege(session_user, namespace.oid, privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_schema_privilege(declared.rolname, namespace.oid, privilege))
	UNION ALL
	SELECT privilege || ' on parameter ' || parameter.parname
	FROM pg_catalog.pg_parameter_acl parameter
	CROSS JOIN unnest(ARRAY['SET', 'ALTER SYSTEM']) AS privilege
	WHERE pg_catalog.has_parameter_privilege(session_user, parameter.parname, privilege)
	  AND NOT EXISTS (SELECT 1 FROM declared WHERE pg_catalog.has_parameter_privilege(declared.rolname, parameter.parname, privilege))
	UNION ALL
	SELECT 'default ' || entry.privilege_type || ' on '
	       || CASE defaults.defaclobjtype
	              WHEN 'r' THEN 'tables'
	              WHEN 'S' THEN 'sequences'
	              WHEN 'f' THEN 'functions'
	              WHEN 'T' THEN 'types'
	              WHEN 'n' THEN 'schemas'
	              ELSE defaults.defaclobjtype::text
	          END
	       || ' created by ' || pg_catalog.pg_get_userbyid(defaults.defaclrole)
	       || coalesce(' in schema ' || quote_ident(namespace.nspname), '')
	FROM pg_catalog.pg_default_acl defaults
	CROSS JOIN login
	CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS entry
	LEFT JOIN pg_catalog.pg_namespace namespace ON namespace.oid = defaults.defaclnamespace
	WHERE entry.grantee = login.oid OR defaults.defaclrole = login.oid
	ORDER BY 1`

// reachableRole is one role a login can reach, with everything that would let a
// session holding it leave the tenant boundary.
type reachableRole struct {
	Name         string
	Superuser    bool
	BypassRLS    bool
	CreateRole   bool
	CreateDB     bool
	Replication  bool
	OwnsRelation bool
	OwnsSchema   bool
	OwnsFunction bool
	OwnsDatabase bool
}

// loginAuthority is what a connection's login can reach.
type loginAuthority struct {
	Login       string // session_user
	CurrentRole string // current_user: the role the session starts as
	Reachable   []reachableRole
	// Privileges the login holds that none of the roles its pool declares
	// does, each described as "<privilege> on <object>".
	Privileges []string
}

// loginBoundary is what one pool's login may reach: the roles the store
// declares for it, and nothing that would let a session holding one of them —
// or the bare login — skip or rewrite row-level security.
type loginBoundary struct {
	// Roles are the roles the store declares for the login.
	Roles []string
	// RolesOwnFunctions admits a declared role that owns functions. The
	// migrations make app_control_plane and app_job_worker the owners of the
	// SECURITY DEFINER operations they guard; they make no runtime role the
	// owner of a relation, schema or database, and the login itself the owner
	// of nothing.
	RolesOwnFunctions bool
	// ReadOnly marks the scoped reader's boundary. Its Privileges come from
	// readOnlyLoginPrivilegesQuery, which judges them against what a read-only
	// capability may hold and already says how the login holds each one, rather
	// than from loginPrivilegesQuery's comparison against the declared roles; and
	// the login is admitted whether or not it holds the declared read role,
	// because the Postgres agent grants it only once the store declares it.
	ReadOnly bool
}

// requestLoginBoundary holds the request login to app_tenant alone.
var requestLoginBoundary = loginBoundary{Roles: []string{tenantDatabaseRole}}

// controlPlaneLoginBoundary holds the control-plane login, which the worker
// pools share, to the roles the store declares for it.
var controlPlaneLoginBoundary = loginBoundary{Roles: controlPlaneLoginRoles, RolesOwnFunctions: true}

type authorityQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// inspectLoginAuthority reads the authority of the login q's connection
// authenticated as: the roles it reaches (loginRolesQuery) and the privileges
// it holds beyond every role boundary declares (loginPrivilegesQuery). Every
// new request, control-plane and worker connection, and the infrastructure
// suite, judge a login from it.
func inspectLoginAuthority(ctx context.Context, q authorityQuerier, boundary loginBoundary) (loginAuthority, error) {
	authority, err := inspectReachableRoles(ctx, q)
	if err != nil {
		return loginAuthority{}, err
	}
	rows, err := q.Query(ctx, loginPrivilegesQuery, boundary.Roles)
	if err != nil {
		return loginAuthority{}, err
	}
	if authority.Privileges, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return loginAuthority{}, err
	}
	return authority, nil
}

// inspectReachableRoles reads the roles the login q's connection authenticated
// as can reach, through loginRolesQuery.
func inspectReachableRoles(ctx context.Context, q authorityQuerier) (loginAuthority, error) {
	rows, err := q.Query(ctx, loginRolesQuery)
	if err != nil {
		return loginAuthority{}, err
	}
	defer rows.Close()
	var authority loginAuthority
	for rows.Next() {
		var role reachableRole
		if err := rows.Scan(&authority.CurrentRole, &authority.Login, &role.Name,
			&role.Superuser, &role.BypassRLS, &role.CreateRole, &role.CreateDB, &role.Replication,
			&role.OwnsRelation, &role.OwnsSchema, &role.OwnsFunction, &role.OwnsDatabase); err != nil {
			return loginAuthority{}, err
		}
		authority.Reachable = append(authority.Reachable, role)
	}
	if err := rows.Err(); err != nil {
		return loginAuthority{}, err
	}
	if len(authority.Reachable) == 0 {
		return loginAuthority{}, errors.New("the session login is not a role in pg_roles")
	}
	return authority, nil
}

// beyond lists everything the login reaches past boundary: one entry per role —
// any role other than the login itself and the declared roles, and any
// reachable role that is a superuser, BYPASSRLS, CREATEROLE, CREATEDB or
// REPLICATION, or that owns a relation, schema or database, or a function
// unless boundary lets that declared role own one — and one per privilege the
// login holds that no declared role does. Empty means a session on this login
// stays inside the policies of the roles it is declared for, whatever role it
// selects.
func (a loginAuthority) beyond(boundary loginBoundary) []string {
	declared := strings.Join(boundary.Roles, ", ")
	if boundary.ReadOnly {
		// The scoped reader may reach itself, and the read role it is delegated
		// once the store declares one.
		declared = strings.Join(append([]string{"the login itself"}, boundary.Roles...), " or ")
	}
	var excess []string
	for _, role := range a.Reachable {
		isDeclared := role.Name != a.Login && slices.Contains(boundary.Roles, role.Name)
		var reasons []string
		if role.Name != a.Login && !isDeclared {
			reasons = append(reasons, "a role other than "+declared)
		}
		for _, attribute := range []struct {
			held bool
			name string
		}{
			{role.Superuser, "SUPERUSER"},
			{role.BypassRLS, "BYPASSRLS"},
			{role.CreateRole, "CREATEROLE"},
			{role.CreateDB, "CREATEDB"},
			{role.Replication, "REPLICATION"},
			{role.OwnsRelation, "owns a relation"},
			{role.OwnsSchema, "owns a schema"},
			{role.OwnsFunction && (!isDeclared || !boundary.RolesOwnFunctions), "owns a function"},
			{role.OwnsDatabase, "owns a database"},
		} {
			if attribute.held {
				reasons = append(reasons, attribute.name)
			}
		}
		if len(reasons) > 0 {
			excess = append(excess, fmt.Sprintf("%s (%s)", role.Name, strings.Join(reasons, ", ")))
		}
	}
	for _, privilege := range a.Privileges {
		if boundary.ReadOnly {
			// The reader's findings already say how the login came to hold it.
			excess = append(excess, privilege)
			continue
		}
		excess = append(excess, privilege+" (held by the login, not by "+strings.Join(boundary.Roles, " or ")+")")
	}
	return excess
}

// beyondTenant is beyond for the request login: empty means a request session
// on this login stays inside the tenant policies whatever role it selects.
func (a loginAuthority) beyondTenant() []string { return a.beyond(requestLoginBoundary) }

// requireRequestLoginAuthority is the request pool's AfterConnect: it fails
// closed unless the connection's login starts as app_tenant and can reach
// nothing wider. It judges every new physical connection before the pool hands
// it out, not only the first: a membership or privilege granted to the request
// login after startup, or a session default role that did not apply —
// PostgreSQL only warns and leaves the session as the bare login — refuses the
// connection instead of serving from it. The credential is provisioned by the
// deployment, not by this process, so this is where a misprovisioned or
// widened request credential is caught.
func requireRequestLoginAuthority(ctx context.Context, conn *pgx.Conn) error {
	authority, err := inspectLoginAuthority(ctx, conn, requestLoginBoundary)
	if err != nil {
		return fmt.Errorf("inspect request Postgres login authority: %w", err)
	}
	if excess := authority.beyondTenant(); len(excess) > 0 {
		return fmt.Errorf("request Postgres login %q reaches beyond %s: %s; cross-tenant roles belong to the control-plane login and request privileges to %s", authority.Login, tenantDatabaseRole, strings.Join(excess, "; "), tenantDatabaseRole)
	}
	if authority.CurrentRole != tenantDatabaseRole {
		return fmt.Errorf("request Postgres login %q starts as %q, not %s; declare %s as the store's first runtime-read-write role", authority.Login, authority.CurrentRole, tenantDatabaseRole, tenantDatabaseRole)
	}
	return nil
}

// requireControlPlaneLoginAuthority is the AfterConnect of the control-plane
// pool and of the billing, webhook-projection and job worker pools, which all
// authenticate as the control-plane login. It refuses the connection if that
// login reaches any role besides the ones the store declares for it —
// app_control_plane and the three worker roles; if the login or any role it
// reaches is a superuser, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION role,
// or owns a relation, schema or database; if the login itself owns a function
// (a declared role may: the migrations make app_control_plane and
// app_job_worker the owners of the SECURITY DEFINER operations they guard); or
// if the login holds a privilege none of its declared roles holds. It fails
// closed on any query error. The declared roles span tenants only through the
// exact-role policies and grants the migrations give them, so a login that
// reaches further — a membership, attribute, ownership or direct grant added by
// misprovisioning, before startup or after it — would carry that authority into
// every cross-tenant path. Judging every new connection and every checkout
// rather than once at boot catches a change made after startup.
func requireControlPlaneLoginAuthority(ctx context.Context, conn *pgx.Conn) error {
	authority, err := inspectLoginAuthority(ctx, conn, controlPlaneLoginBoundary)
	if err != nil {
		return fmt.Errorf("inspect control-plane Postgres login authority: %w", err)
	}
	if excess := authority.beyond(controlPlaneLoginBoundary); len(excess) > 0 {
		return fmt.Errorf("control-plane Postgres login %q reaches beyond the roles the store declares for it (%s): %s", authority.Login, strings.Join(controlPlaneLoginRoles, ", "), strings.Join(excess, "; "))
	}
	return nil
}

// readerConnectionPolicy is the scoped reader's per-connection and per-checkout
// judgement. requireReaderLoginAuthority takes the batching interface so the
// suite can judge a login through a pool as well; a *pgx.Conn satisfies it, and
// this adapter is what makes that a scopedpostgres.ConnectionPolicy.
func readerConnectionPolicy(ctx context.Context, conn *pgx.Conn) error {
	return requireReaderLoginAuthority(ctx, conn)
}

// writerConnectionPolicy judges the scoped writer. That pool authenticates as
// the request login, so it is held to the request login's boundary — the same
// judgement requestPool's own AfterConnect applies. Before the primitive
// exposed this seam the scoped writer was a physically separate pool that no
// application policy ever saw: accounts calls only Reader(), so it carried no
// live traffic, but an unjudged connection on the request credential is a
// surface whether or not anything currently borrows it.
func writerConnectionPolicy(ctx context.Context, conn *pgx.Conn) error {
	return requireRequestLoginAuthority(ctx, conn)
}

// configureConnection parses a Codefly connection secret into a pool config and
// attaches credential rotation. The request, control-plane and worker pools use
// it; the scoped reader/writer pools are opened by service-postgres Open. A nil
// hook preserves the URL-embedded password.
func configureConnection(connectionURL string, hook beforeConnectHook) (*pgxpool.Config, error) {
	if strings.TrimSpace(connectionURL) == "" {
		return nil, errors.New("postgres connection URL is required")
	}
	profile, err := DatabaseTransportProfile()
	if err != nil {
		return nil, err
	}
	config, err := parseDatabaseTransport(connectionURL, profile, hook != nil)
	if err != nil {
		return nil, err
	}
	config.BeforeConnect = hook
	return config, nil
}

// NewPostgresStoreFromURL opens a control-plane-only store from one explicit
// connection URL, for the operator tools (role-catalog-import,
// membership-integrity-scan). It is never the served process: it has no
// request boundary, so WithOrgTx, WithUserTx and the scoped reads refuse, and
// every transaction it runs is a service-postgres Maintenance as
// app_control_plane.
//
// The URL is the store's control-plane capability (control-plane-connection),
// or any login the store provisions the same way: one that may assume
// app_control_plane and is neither privileged nor an owner. The migration
// principal is refused — it creates roles and owns the tables, which is
// exactly what OpenMaintenance will not run application work as.
//
// This path intentionally does NOT attach the token-rotation hook: callers pass
// a fully specified URL and must not have that credential silently replaced by
// a process-wide token file.
func NewPostgresStoreFromURL(ctx context.Context, connectionURL string) (*PostgresStore, error) {
	if _, err := configureConnection(connectionURL, nil); err != nil {
		return nil, fmt.Errorf("parse the control-plane connection: %w", err)
	}
	controlPlane, err := openControlPlane(ctx, connectionURL, nil)
	if err != nil {
		return nil, err
	}
	store := &PostgresStore{Close: controlPlane.close}
	controlPlane.assign(store)
	return store, nil
}

// databaseTokenFileEnv names the file an external-identity sidecar rewrites with
// a fresh database access token (e.g. an Entra oss-rdbms token) on a rotation
// interval shorter than the token's ~1h lifetime. External-identity deployments
// set it; local password deployments leave it unset.
const databaseTokenFileEnv = "POSTGRES_TOKEN_FILE"

// databaseTokenFilesEnv maps exact database login names to absolute projected
// token paths. Distinct external identities must not share a single token.
const databaseTokenFilesEnv = "POSTGRES_TOKEN_FILES"

// Database access tokens are compact JWTs. Keep enough headroom for provider
// claim growth while preventing a malformed projected file from allocating
// without bound on every connection attempt.
const maxDatabaseTokenBytes = 64 << 10

// tokenFileAccessTokenProvider selects the exact physical login's projected
// file and rereads it for each connection. Invalid configuration returns a
// refusing provider, never nil: falling back to URL passwords would hide a
// broken external-identity binding. The single-file mode remains available for
// deployments whose principals intentionally use one credential.
func tokenFileAccessTokenProvider() scopedpostgres.AccessTokenProvider {
	path := strings.TrimSpace(os.Getenv(databaseTokenFileEnv))
	if raw := os.Getenv(databaseTokenFilesEnv); raw != "" {
		paths, err := parseTokenFilePaths(raw)
		if path != "" {
			err = errors.New("POSTGRES_TOKEN_FILE and POSTGRES_TOKEN_FILES are mutually exclusive")
		}
		return func(ctx context.Context, username string) (string, error) {
			if err != nil {
				return "", err
			}
			selected, ok := paths[username]
			if !ok {
				return "", fmt.Errorf("no database token file configured for login %q", username)
			}
			return readTokenFile(ctx, selected)
		}
	}
	if path == "" {
		return nil
	}
	return func(ctx context.Context, _ string) (string, error) {
		return readTokenFile(ctx, path)
	}
}

// Reject ambiguous maps (including duplicate keys) without echoing environment
// values into startup logs. Paths are configuration, never credential contents.
func parseTokenFilePaths(raw string) (map[string]string, error) {
	invalid := errors.New("POSTGRES_TOKEN_FILES must be a nonempty JSON object of exact login names to absolute token-file paths")
	d := json.NewDecoder(strings.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, invalid
	}
	paths := make(map[string]string)
	for d.More() {
		key, err := d.Token()
		username, ok := key.(string)
		if err != nil || !ok || username == "" || strings.TrimSpace(username) != username {
			return nil, invalid
		}
		var path string
		if err := d.Decode(&path); err != nil || !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
			return nil, invalid
		}
		if _, exists := paths[username]; exists {
			return nil, invalid
		}
		paths[username] = path
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(paths) == 0 {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	return paths, nil
}

// accessTokenBeforeConnect adapts the shared provider into the pgx hook the
// request and control-plane pools use; neither selects a role on checkout.
func accessTokenBeforeConnect(provider scopedpostgres.AccessTokenProvider) beforeConnectHook {
	if provider == nil {
		return nil
	}
	return func(ctx context.Context, connConfig *pgx.ConnConfig) error {
		token, err := provider(ctx, connConfig.User)
		if err != nil {
			return err
		}
		connConfig.Password = token
		return nil
	}
}

// readTokenFile reads one bounded rotating-token snapshot. os.File reads cannot
// be cancelled portably; spawning a goroutine per connection would only return
// early while leaking blocked readers during a storage failure. The projected
// file is local, so check cancellation before and after the bounded read instead.
// The sidecar contract (platform infrastructure) is to publish each new token with an
// atomic rename; without it a read could observe a partial write, which would
// surface as an authentication failure.
func readTokenFile(ctx context.Context, path string) (string, error) {
	if ctx == nil {
		return "", errors.New("database token read context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read database token file %q: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxDatabaseTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("read database token file %q: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(raw) > maxDatabaseTokenBytes {
		return "", fmt.Errorf("database token file %q exceeds %d bytes", path, maxDatabaseTokenBytes)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("database token file %q is empty", path)
	}
	return token, nil
}

var _ business.Store = (*PostgresStore)(nil)

// Ping proves the store answers: one control-plane read and one read of the
// request boundary's read-only login. It is the status handler's readiness
// check, and it opens nothing a request could use.
func (s *PostgresStore) Ping(ctx context.Context) error {
	if err := withMaintenanceRead(ctx, s.controlPlane, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
		var one int
		return tx.QueryRow(ctx, `SELECT 1`).Scan(&one)
	}); err != nil {
		return err
	}
	if s.requests == nil {
		return nil
	}
	return s.requests.VerifyRoles(ctx)
}

// ProviderRegistered reports whether an identity provider id exists in the
// identity_providers reference catalog. user_identities.provider is a foreign
// key into that catalog, so an unregistered provider cannot create identities;
// startup checks this to fail closed before the first login rather than after.
// The catalog is global and carries no row security: it is read on the
// control plane.
func (s *PostgresStore) ProviderRegistered(ctx context.Context, providerID string) (bool, error) {
	var exists bool
	err := s.readGlobalCatalog(ctx, func(ctx context.Context, q QueryExecutor) error {
		return q.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM identity_providers WHERE provider_id = $1)`,
			providerID,
		).Scan(&exists)
	})
	if err != nil {
		return false, fmt.Errorf("query identity provider registration: %w", err)
	}
	return exists, nil
}

// readGlobalCatalog runs fn on the transaction ctx carries, or, when it carries
// none, in a control-plane read of its own. It is for the global catalogs —
// plans, email templates, platform administrators, retention policies,
// identity providers — that carry no row security and belong to no tenant or
// user: the explicit control-plane path, recorded at its call site like every
// other.
func (s *PostgresStore) readGlobalCatalog(ctx context.Context, fn func(context.Context, QueryExecutor) error) error {
	if tx := storetx.Tx(ctx); tx != nil {
		return fn(ctx, tx)
	}
	recordControlPlane(ctx)
	return s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context) error {
		return fn(ctx, storetx.Tx(ctx))
	})
}

type QueryExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ReadQueryExecutor is the repository surface shared by legacy transactions
// and service-postgres ReadTx. It intentionally cannot mutate.
type ReadQueryExecutor interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// readAs runs fn in one read of the verified database identity's tenant and
// user, both bound together, on the scoped-read Store: app_tenant_read on the
// read-only login. Inside a source-read snapshot it reads on the snapshot.
func (s *PostgresStore) readAs(ctx context.Context, tenantID, userID string, fn func(context.Context, ReadQueryExecutor) error) error {
	if err := auth.RequireVerifiedDatabaseScope(ctx, tenantID, userID); err != nil {
		return err
	}
	if snapshot, ok := ctx.Value(sourceReadSnapshotKey{}).(sourceReadSnapshot); ok {
		return fn(ctx, snapshot.tx)
	}
	// Accounts accepts equivalent UUID spellings at its domain boundary; the
	// library compares exact strings, so it binds the canonical verified
	// values, not the caller's spelling.
	verifiedTenantID, verifiedUserID, ok := auth.VerifiedDatabaseIdentity(ctx)
	if !ok {
		return auth.ErrVerifiedDatabaseIdentityRequired
	}
	capability, err := requestCapability(s.scopedReads, verifiedTenantID, verifiedUserID, scopedpostgres.Read)
	if err != nil {
		return err
	}
	return s.scopedReads.Read(capability.Context(ctx), func(ctx context.Context, tx scopedpostgres.ReadTx) error {
		return fn(ctx, tx)
	})
}

// getQueryExecutor returns the store transaction ctx carries, whatever it was
// opened on — Store methods run inside WithControlPlane on the control-plane
// transaction, as they run inside WithOrgTx on the request one. A context that
// carries none gets an executor that refuses every statement: there is no
// unscoped path to the database. Every Store method runs inside its tenant or
// user scope, or on the control plane.
func (s *PostgresStore) getQueryExecutor(ctx context.Context) QueryExecutor {
	if tx := storetx.Tx(ctx); tx != nil {
		return tx
	}
	return unscopedExecutor{}
}

// ErrNoStoreTransaction is a Store method called outside any transaction.
var ErrNoStoreTransaction = errors.New("store: no transaction on this context; run it inside its tenant or user scope (WithOrgTx, WithUserTx, As(identity).Within) or on the control plane (WithControlPlane)")

// unscopedExecutor refuses every statement before it reaches the database.
type unscopedExecutor struct{}

func (unscopedExecutor) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, ErrNoStoreTransaction
}

func (unscopedExecutor) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, ErrNoStoreTransaction
}

func (unscopedExecutor) QueryRow(context.Context, string, ...any) pgx.Row {
	return refusedRow{}
}

type refusedRow struct{}

func (refusedRow) Scan(...any) error { return ErrNoStoreTransaction }

func (s *PostgresStore) GetUserByIdentity(ctx context.Context, identity *gen.UserIdentity) (*gen.User, error) {
	w := wool.Get(ctx).In("GetUserByIdentity")
	executor := s.getQueryExecutor(ctx)

	var user gen.User
	query := `
        SELECT u.uuid, u.primary_email, u.created_at, u.updated_at, u.last_login, 
               u.status, u.profile, u.email_verified
        FROM users u
        JOIN user_identities ui ON u.uuid = ui.user_uuid
        WHERE ui.provider = $1 AND ui.provider_id = $2`

	var (
		createdAt time.Time
		updatedAt time.Time
		lastLogin *time.Time
		profile   []byte // for JSONB
		status    string
	)

	err := executor.QueryRow(ctx, query, identity.Provider, identity.ProviderId).Scan(
		&user.Uuid,
		&user.PrimaryEmail,
		&createdAt,
		&updatedAt,
		&lastLogin,
		&status,
		&profile,
		&user.EmailVerified,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, w.Wrapf(err, "failed to scan user")
	}

	// Convert timestamps to protobuf
	user.CreatedAt = timestamppb.New(createdAt)
	user.UpdatedAt = timestamppb.New(updatedAt)
	if lastLogin != nil {
		user.LastLogin = timestamppb.New(*lastLogin)
	}

	// Parse status
	user.Status = parseUserStatus(status)

	// Parse profile JSONB
	if len(profile) > 0 {
		profileMap := make(map[string]string)
		if err := json.Unmarshal(profile, &profileMap); err != nil {
			return nil, w.Wrapf(err, "failed to unmarshal profile")
		}
		user.Profile = profileMap
	}

	return &user, nil
}
func (s *PostgresStore) RegisterUser(ctx context.Context, user *gen.User, identity *gen.UserIdentity) error {
	w := wool.Get(ctx).In("RegisterUser")

	// Registration is pre-auth (no user/org context yet) and writes
	// users + user_identities + the personal org — all RLS-protected.
	// Registration is an explicit control-plane capability because no
	// tenant or user scope exists until these rows have been created, so it
	// runs on the control-plane login, which alone holds the role.
	return s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(ctx context.Context) error {
		executor := s.getQueryExecutor(ctx)

		// First check if this identity already exists
		var existingUserUUID string
		err := executor.QueryRow(ctx, `
            SELECT user_uuid 
            FROM user_identities 
            WHERE provider = $1 AND provider_id = $2`,
			identity.Provider,
			identity.ProviderId,
		).Scan(&existingUserUUID)

		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return w.Wrapf(err, "failed to check existing identity")
		}

		// If identity exists, return AlreadyExists error
		if existingUserUUID != "" {
			return status.Errorf(codes.AlreadyExists,
				"user already exists with provider %s and id %s",
				identity.Provider, identity.ProviderId)
		}

		// If it's a new identity, check if email is already registered
		var existingEmailUserUUID string
		err = executor.QueryRow(ctx, `
            SELECT uuid 
            FROM users 
            WHERE primary_email = $1`,
			user.PrimaryEmail,
		).Scan(&existingEmailUserUUID)

		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return w.Wrapf(err, "failed to check existing email")
		}

		// If email exists, might want to handle linking instead of error
		if existingEmailUserUUID != "" {
			return status.Errorf(codes.AlreadyExists,
				"email %s is already registered",
				user.PrimaryEmail)
		}

		// The uuid is caller-supplied, so the insert below can collide on the
		// primary key. Deleted users keep their row, so this deliberately does
		// not filter on status.
		var uuidTaken bool
		err = executor.QueryRow(ctx, `
            SELECT EXISTS (SELECT 1 FROM users WHERE uuid = $1)`,
			user.Uuid,
		).Scan(&uuidTaken)
		if err != nil {
			return w.Wrapf(err, "failed to check existing user id")
		}
		if uuidTaken {
			return status.Errorf(codes.AlreadyExists,
				"user id %s is already registered",
				user.Uuid)
		}

		// Create new user
		profileJSON, err := json.Marshal(user.Profile)
		if err != nil {
			return w.Wrapf(err, "failed to marshal profile")
		}

		_, err = executor.Exec(ctx, `
            INSERT INTO users (
                uuid, primary_email, created_at, updated_at, status,
                profile, email_verified
            ) VALUES (
                $1, $2, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, $3,
                $4, $5
            )`,
			user.Uuid,
			user.PrimaryEmail,
			userStatusToString(user.Status),
			profileJSON,
			identity.EmailVerified, // Use identity's email verification status
		)
		if err != nil {
			return w.Wrapf(err, "failed to insert user")
		}

		// Create the identity
		providerDataJSON, err := json.Marshal(identity.ProviderData)
		if err != nil {
			return w.Wrapf(err, "failed to marshal provider data")
		}

		_, err = executor.Exec(ctx, `
            INSERT INTO user_identities (
                uuid, user_uuid, provider, provider_id, provider_email,
                created_at, provider_data, email_verified
            ) VALUES (
                $1, $2, $3, $4, $5,
                CURRENT_TIMESTAMP, $6, $7
            )`,
			identity.Uuid,
			user.Uuid,
			identity.Provider,
			identity.ProviderId,
			identity.ProviderEmail,
			providerDataJSON,
			identity.EmailVerified,
		)
		if err != nil {
			return w.Wrapf(err, "failed to insert identity")
		}

		return nil
	})
}

func (s *PostgresStore) LinkIdentity(ctx context.Context, userUUID string, identity *gen.UserIdentity) error {
	w := wool.Get(ctx).In("LinkIdentity")

	// Nothing outside the tests links an identity, so nothing decides which
	// authority it runs with: it runs only on the transaction its caller
	// holds, and is refused without one, like every other Store method.
	if storetx.Tx(ctx) == nil {
		return ErrNoStoreTransaction
	}
	return func(ctx context.Context) error {
		executor := s.getQueryExecutor(ctx)

		// Check if identity already exists
		var existingUserUUID string
		err := executor.QueryRow(ctx, `
            SELECT user_uuid 
            FROM user_identities 
            WHERE provider = $1 AND provider_id = $2`,
			identity.Provider,
			identity.ProviderId,
		).Scan(&existingUserUUID)

		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return w.Wrapf(err, "failed to check existing identity")
		}

		if existingUserUUID != "" {
			return status.Errorf(codes.AlreadyExists,
				"identity already exists with provider %s and id %s",
				identity.Provider, identity.ProviderId)
		}

		// Create the new identity
		providerDataJSON, err := json.Marshal(identity.ProviderData)
		if err != nil {
			return w.Wrapf(err, "failed to marshal provider data")
		}

		_, err = executor.Exec(ctx, `
            INSERT INTO user_identities (
                uuid, user_uuid, provider, provider_id, provider_email,
                created_at, provider_data, email_verified
            ) VALUES (
                $1, $2, $3, $4, $5,
                CURRENT_TIMESTAMP, $6, $7
            )`,
			identity.Uuid,
			userUUID,
			identity.Provider,
			identity.ProviderId,
			identity.ProviderEmail,
			providerDataJSON,
			identity.EmailVerified,
		)
		if err != nil {
			return w.Wrapf(err, "failed to insert identity")
		}

		return nil
	}(ctx)
}

func (s *PostgresStore) ClearAll(ctx context.Context) error {
	w := wool.Get(ctx).In("ClearAll")

	// Most tables here are RLS-protected (Phase 2B-2F). A bare DELETE
	// under app_tenant with no codefly.current_tenant_id set returns ZERO
	// rows — that's fail-closed for production but sabotages test
	// cleanup. Wrap in WithControlPlane so the deletes actually fire across
	// every tenant.
	//
	// Use DELETE instead of TRUNCATE to avoid CASCADE wiping roles
	// table. Errors are intentionally swallowed per-statement:
	// ClearAll runs in test cleanup against a possibly partial
	// schema, and we want best-effort even if some tables haven't
	// been migrated yet.
	return s.WithControlPlane(ctx, func(ctx context.Context) error {
		executor := s.getQueryExecutor(ctx)
		for _, stmt := range []string{
			// gdpr_requests deliberately does not reference users: a privacy
			// request outlives its subject, so nothing cascades it away.
			"DELETE FROM gdpr_requests",
			// What a fixture applied is gone with the rows it applied.
			"DELETE FROM fixture_applications",
			"DELETE FROM role_assignments",
			"DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE NOT built_in)",
			"DELETE FROM roles WHERE NOT built_in",
			"DELETE FROM team_members",
			"DELETE FROM teams",
			"DELETE FROM organization_members",
			"DELETE FROM organizations",
			"DELETE FROM user_identities",
			"DELETE FROM users",
		} {
			if _, err := executor.Exec(ctx, stmt); err != nil {
				w.Debug("ClearAll statement failed (continuing)",
					wool.Field("stmt", stmt), wool.ErrField(err))
			}
		}
		return nil
	})
}

// Helper functions for status conversion
func parseUserStatus(status string) gen.UserStatus {
	switch status {
	case "active":
		return gen.UserStatus_USER_STATUS_ACTIVE
	case "inactive":
		return gen.UserStatus_USER_STATUS_INACTIVE
	case "suspended":
		return gen.UserStatus_USER_STATUS_SUSPENDED
	case "deleted":
		return gen.UserStatus_USER_STATUS_DELETED
	default:
		return gen.UserStatus_USER_STATUS_UNSPECIFIED
	}
}

func userStatusToString(status gen.UserStatus) string {
	switch status {
	case gen.UserStatus_USER_STATUS_ACTIVE:
		return "active"
	case gen.UserStatus_USER_STATUS_INACTIVE:
		return "inactive"
	case gen.UserStatus_USER_STATUS_SUSPENDED:
		return "suspended"
	case gen.UserStatus_USER_STATUS_DELETED:
		return "deleted"
	default:
		return "active" // Default to active for new users
	}
}
