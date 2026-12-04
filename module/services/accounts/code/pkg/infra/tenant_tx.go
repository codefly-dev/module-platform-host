package infra

import (
	"accounts/pkg/auth"
	"accounts/pkg/infra/internal/txbind"
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/codefly-dev/core/wool"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
)

const (
	// tenantDatabaseRole is the only role a request connection may hold.
	tenantDatabaseRole = "app_tenant"
	// tenantReadDatabaseRole is the one role the read-only login may reach:
	// the store declares it in runtime-read-only-roles, the Postgres agent
	// revokes the login's own SELECT grants and grants it this role, and the
	// request Store assumes it for every read transaction.
	tenantReadDatabaseRole = "app_tenant_read"
	// controlPlaneDatabaseRole is the audited cross-tenant role WithControlPlane
	// assumes, on the control-plane pool only.
	controlPlaneDatabaseRole = "app_control_plane"
)

// The two transaction-local settings that carry a request's scope into the
// database. They are the defaults of the platform's Postgres library
// (codefly-dev/service-postgres, libs/go/store.go), which is what installs them
// for a transaction opened through the scoped factory, and what every other
// store on this platform reads back — so the host declares no names of its own
// and the SQL this package writes by hand names them from here. Every policy,
// and every SECURITY DEFINER operation that judges a caller's scope, reads
// exactly these two; migration 65 renamed the host's own app.current_org_id and
// app.current_user_id onto them, and migration 66 left those two readable
// behind them for the length of the compatibility window below. These are the
// names the library's own scoped pools bind, and the only ones they can bind,
// which is why a catalog that does not read them is refused at startup
// (requireCatalogReadsScopeSettings) rather than served empty.
const (
	TenantScopeSetting = "codefly.current_tenant_id"
	UserScopeSetting   = "codefly.current_user_id"
)

// The two names the host carried before migration 65, which migration 66's
// policies read behind the library's two for the length of the compatibility
// window.
//
// A rename of an RLS setting cannot be deployed in one step. The policy and the
// binary that binds it ship separately, and the predicate is
// `col::text = current_setting(<name>, true)`: the half that loses the race
// reads an unset setting, which is zero rows on every scoped SELECT and a WITH
// CHECK failure on every INSERT, with no error anywhere. A rolling update puts
// pre-rename pods against a renamed catalog; rolling the image back with the
// migration applied leaves the fleet there until someone notices that the
// product is empty.
//
// So this process binds all four names, and migration 66's predicates read the
// library's name first and the retired one behind it. That makes one image
// correct against a catalog from before the rename, one from after it, and one
// in the window — which is what lets the catalog and the fleet move
// independently. Both halves go when the window closes; nothing but
// bindRequestScopeSQL and migration 66 may name them.
const (
	LegacyTenantScopeSetting = "app.current_org_id"
	LegacyUserScopeSetting   = "app.current_user_id"
)

// controlPlaneCounters tracks, per call site, the cumulative number of
// WithControlPlane invocations during the api process's lifetime. The
// callsite key is "<file>:<line>" of the caller of WithControlPlane —
// gives operators a greppable manifest of every place that intentionally
// skips RLS. Resets on process restart.
//
// Why this matters: every WithControlPlane is a deliberate skip-RLS act.
// In a healthy system the call sites are a short, audited list
// (workers + platform-admin + a few cross-tenant lookups). If a
// new call site appears in production without code review, that's
// a security finding.
//
// Phase 4 of RLS_PLAN.md called for "bypass-role audit": this is
// the runtime half. The static half is TestControlPlaneCallSites, which
// fails when a call site appears or disappears until its committed list
// (testdata/control_plane_call_sites.txt) is updated in review. Combined,
// they're how operators answer "show me every line that bypasses
// RLS today, and how often each fires."
var controlPlaneCounters sync.Map // map[string]*int64

// ControlPlaneCounters returns a snapshot of (callsite → count) for every
// call site that has invoked WithControlPlane since process start.
// Exposed for ops dashboards / smoke tests / audit tooling.
func ControlPlaneCounters() map[string]int64 {
	out := map[string]int64{}
	controlPlaneCounters.Range(func(k, v any) bool {
		out[k.(string)] = atomic.LoadInt64(v.(*int64))
		return true
	})
	return out
}

// orgTxCount is the cumulative WithOrgTx invocation count. Exposed
// via OrgTxCount() so perf-sensitive paths (e.g. GetOrgEntitlements)
// can pin "single transaction across N reads" via a test that checks
// the delta between calls.
var orgTxCount int64

// OrgTxCount returns the cumulative WithOrgTx invocation count.
func OrgTxCount() int64 { return atomic.LoadInt64(&orgTxCount) }

// recordControlPlane increments the per-callsite counter and emits a wool
// debug event. Called once per WithControlPlane invocation.
func recordControlPlane(ctx context.Context) {
	// Caller skip = 2: recordControlPlane → WithControlPlane → real call site.
	_, file, line, ok := runtime.Caller(2)
	site := "unknown"
	if ok {
		site = trimToProjectPath(file) + ":" + itoa(line)
	}
	v, _ := controlPlaneCounters.LoadOrStore(site, new(int64))
	atomic.AddInt64(v.(*int64), 1)
	// Debug-level: visible in dev, not noisy in prod (Info would be
	// too loud given webhook-dispatcher / reconciliation loops fire
	// many times/min). Aggregate counts via ControlPlaneCounters() are the
	// production-grade signal.
	wool.Get(ctx).In("WithControlPlane").Debug("control-plane role assumed", wool.Field("site", site))
}

func trimToProjectPath(file string) string {
	const marker = "/saas-starter/"
	if i := lastIndex(file, marker); i >= 0 {
		return file[i+len(marker):]
	}
	return file
}

func lastIndex(s, sub string) int {
	for i := len(s) - len(sub); i >= 0; i-- {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// WithOrgTx runs fn in one write transaction of the request Store bound to
// orgID and no user: service-postgres assumes app_tenant on the read-write
// login and binds codefly.current_tenant_id (and its retired alias) to orgID
// and the user setting to the empty string, transaction-locally, so an org
// transaction cannot read a user's sessions or mfa_devices.
//
// The context fn receives carries the transaction for downstream
// getQueryExecutor lookups, so Store methods called inside fn run on it.
//
// Control plane: code paths that legitimately span tenants use
// WithControlPlane, which runs on a separate login, never WithOrgTx.
//
// DO NOT NEST: a WithOrgTx, WithUserTx or WithOrgReadSnapshot opened with the
// context of another one's callback is refused by the Store
// (scopedpostgres.ErrNestedTransaction) before it takes a second connection.
// Open ONE transaction at the service layer and call several Store methods
// inside it; a Store method that needs its own atomicity joins the
// transaction its context carries.
func (s *PostgresStore) WithOrgTx(ctx context.Context, orgID string, fn func(ctx context.Context) error) error {
	if orgID == "" {
		// A WithOrgTx call with empty orgID is almost certainly a bug
		// — if RLS is enabled, the empty setting would silently
		// reject reads. Surface it loudly.
		return errEmptyOrgID
	}
	// Read-only source projection callbacks must not open a second snapshot
	// when existing authority helpers enter their tenant transaction.
	if snapshot, ok := ctx.Value(sourceReadSnapshotKey{}).(sourceReadSnapshot); ok {
		_, owner, _ := auth.VerifiedDatabaseIdentity(ctx)
		if err := auth.RequireVerifiedDatabaseScope(ctx, orgID, owner); err != nil {
			return err
		}
		// The snapshot bound the org it was opened for — the verified tenant
		// orgID was just checked to name — and cleared the user half.
		return fn(txbind.BindRequest(ctx, snapshot.tx, snapshot.orgID, ""))
	}
	atomic.AddInt64(&orgTxCount, 1)
	return s.requestWrite(ctx, orgID, "", fn)
}

// WithOrgReadSnapshot is the read-only twin of WithOrgTx for a read that must
// describe ONE moment: fn's statements share a REPEATABLE READ snapshot, read
// as app_tenant_read on the read-only login, so a write that commits between
// two of them is seen by neither or by both. Store methods inside it reach the
// snapshot through getQueryExecutor exactly as they reach a WithOrgTx
// transaction; one that writes is refused. Same no-nesting rule as WithOrgTx.
func (s *PostgresStore) WithOrgReadSnapshot(ctx context.Context, orgID string, fn func(ctx context.Context) error) error {
	if orgID == "" {
		return errEmptyOrgID
	}
	return s.requestRead(ctx, orgID, "", func(ctx context.Context, tx scopedpostgres.ReadTx) error {
		return fn(txbind.BindRequest(ctx, tx, orgID, ""))
	})
}

// errEmptyOrgID is returned when WithOrgTx is invoked without an
// org id. Loud failure so a bug surfaces in tests, not silently
// in production behind RLS.
type errString string

func (e errString) Error() string { return string(e) }

const errEmptyOrgID errString = "WithOrgTx: orgID is required"

// WithUserTx is the user-scoped twin of WithOrgTx: fn runs in one write
// transaction bound to userID and no tenant, so RLS policies on user-scoped
// tables (notifications, mfa_devices, sessions) filter to that user. Empty
// userID is rejected (loud, fail-closed). Same no-nesting rule as WithOrgTx.
// Cross-user readers (platform admin, the refresh-token lookup during login)
// use WithControlPlane.
func (s *PostgresStore) WithUserTx(ctx context.Context, userID string, fn func(ctx context.Context) error) error {
	if userID == "" {
		return errEmptyUserID
	}
	return s.requestWrite(ctx, "", userID, fn)
}

const errEmptyUserID errString = "WithUserTx: userID is required"

// errNoRequestBoundary is a request transaction asked of a store that has no
// request Store: the single-credential tooling store.
var errNoRequestBoundary = errors.New("request Postgres boundary is unavailable on this store")

// requestCapability is the Binding of one request transaction: the request
// scope its caller was admitted to, for the given access. The library binds
// exactly that tenant and user (the empty string for a half it does not carry)
// and assumes the role of the access.
func requestCapability(store *scopedpostgres.Store, orgID, userID string, access scopedpostgres.Access) (*scopedpostgres.Capability, error) {
	if store == nil {
		return nil, errNoRequestBoundary
	}
	return store.Capability(scopedpostgres.Binding{
		RequestScope: &scopedpostgres.RequestScope{TenantID: orgID, UserID: userID},
		Principal:    requestPrincipal,
		Reach:        requestReach,
		Mode:         scopedpostgres.Privileged,
		Access:       access,
	})
}

// requestWrite runs fn in one write transaction of the request Store bound to
// orgID and userID, with the transaction on fn's context.
func (s *PostgresStore) requestWrite(ctx context.Context, orgID, userID string, fn func(ctx context.Context) error) error {
	capability, err := requestCapability(s.requests, orgID, userID, scopedpostgres.ReadWrite)
	if err != nil {
		return err
	}
	return s.requests.Write(capability.Context(ctx), func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		return fn(txbind.BindRequest(ctx, tx, orgID, userID))
	})
}

// requestRead runs fn in one read transaction of the request Store bound to
// orgID and userID.
func (s *PostgresStore) requestRead(ctx context.Context, orgID, userID string, fn func(context.Context, scopedpostgres.ReadTx) error) error {
	capability, err := requestCapability(s.requests, orgID, userID, scopedpostgres.Read)
	if err != nil {
		return err
	}
	return s.requests.Read(capability.Context(ctx), fn)
}

// WithControlPlane runs `fn` inside a transaction that assumes the named,
// audited app_control_plane database role for the tx duration. Used ONLY for:
//
//   - Background workers that legitimately scan across tenants
//     (billing reconciliation, scheduled cleanup jobs).
//   - Platform-admin endpoints that present a cross-org view.
//
// Mechanism: the transaction is a service-postgres Maintenance write on the
// control-plane login, which is distinct from the request login and holds SET
// membership in app_control_plane; the library assumes the role and clears
// every tenant and user setting transaction-locally. The request login cannot
// reach that role at all, so nothing on a request connection can widen itself
// into this one.
//
// Treat it like sudo — every call site should be deliberate, with a
// comment explaining why it can't use WithOrgTx. Invariant: a
// WithControlPlane-wrapped function MUST NOT use user-supplied input as a
// filter without explicit SQL — the policy isn't there to catch
// you.
func (s *PostgresStore) WithControlPlane(ctx context.Context, fn func(ctx context.Context) error) error {
	// Record here, rather than inside withControlPlaneTx, so the metric retains
	// the actual capability call site instead of collapsing every caller onto
	// this helper.
	recordControlPlane(ctx)
	return s.withControlPlaneTx(ctx, pgx.TxOptions{}, fn)
}

// WithControlPlaneReadSnapshot runs fn in one control-plane transaction at
// REPEATABLE READ and READ ONLY, so every store read inside it answers from one
// committed snapshot.
func (s *PostgresStore) WithControlPlaneReadSnapshot(ctx context.Context, fn func(ctx context.Context) error) error {
	recordControlPlane(ctx)
	return s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
}

// withControlPlaneTx selects the control-plane Maintenance for options: a
// read-only transaction reads at REPEATABLE READ, a SERIALIZABLE or an explicit
// READ COMMITTED write runs on the capability opened at that level, and every
// other write at the database default.
//
// A control-plane transaction asked for at the database default, or a
// read-only one, inside a control-plane transaction ctx already carries joins
// it rather than opening a second transaction beside it on the same
// capability, which the library refuses (WithoutNestedTransactions): a Store
// method that opens its own control-plane transaction may be called from
// inside one, as As(System()).Within joins one. A read-only outer transaction
// is joined only by a read. A transaction asked for at an explicit isolation
// still opens its own, on the capability opened at that level.
func (s *PostgresStore) withControlPlaneTx(ctx context.Context, options pgx.TxOptions, fn func(ctx context.Context) error) error {
	readOnly := options.AccessMode == pgx.ReadOnly
	if bound, ok := txbind.Lookup(ctx); ok && bound.Pool == txbind.ControlPlane &&
		(readOnly || (options.IsoLevel == "" && bound.Write != nil)) {
		return fn(ctx)
	}
	maintenance := s.controlPlane
	if options.AccessMode != pgx.ReadOnly {
		switch options.IsoLevel {
		case pgx.Serializable:
			maintenance = s.controlPlaneSerializable
		case pgx.ReadCommitted:
			maintenance = s.controlPlaneReadCommitted
		}
	}
	return withControlPlaneTxOn(ctx, maintenance, options.AccessMode == pgx.ReadOnly, fn)
}

// withControlPlaneTxOn runs fn in one transaction of maintenance, a capability
// on the control-plane login, with the transaction on fn's context bound as a
// control-plane one, so Scoped.Within refuses to run a tenant or user
// identity inside it.
func withControlPlaneTxOn(ctx context.Context, maintenance *scopedpostgres.Maintenance, readOnly bool, fn func(ctx context.Context) error) error {
	if maintenance == nil {
		return errors.New("control-plane Postgres capability is unavailable")
	}
	if readOnly {
		return withMaintenanceRead(ctx, maintenance, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
			return fn(txbind.BindControlPlane(ctx, tx))
		})
	}
	writer, err := maintenance.Writer(ctx)
	if err != nil {
		return err
	}
	return writer.InTransaction(ctx, func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		return fn(txbind.BindControlPlane(ctx, tx))
	})
}
