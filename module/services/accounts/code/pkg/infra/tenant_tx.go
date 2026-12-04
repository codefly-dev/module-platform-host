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

// WithIndependentOrgTx runs fn in a write transaction bound to orgID and no
// user that is its own, whatever transaction ctx carries: it commits, or not,
// before it returns, and its caller's rollback does not undo it. It is for a
// write that must outlive its caller's — an observational audit event. It runs
// on the request login through a capability separate from WithOrgTx's, so it
// is not a transaction nested in its caller's on the same capability.
func (s *PostgresStore) WithIndependentOrgTx(ctx context.Context, orgID string, fn func(ctx context.Context) error) error {
	if orgID == "" {
		return errEmptyOrgID
	}
	capability, err := requestCapability(s.scopedReads, orgID, "", scopedpostgres.ReadWrite)
	if err != nil {
		return err
	}
	return s.scopedReads.Write(capability.Context(ctx), func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		return fn(txbind.BindRequest(ctx, tx, orgID, ""))
	})
}

// WithIndependentControlPlane runs fn in a control-plane write of its own,
// whatever transaction ctx carries: the control-plane twin of
// WithIndependentOrgTx.
func (s *PostgresStore) WithIndependentControlPlane(ctx context.Context, fn func(ctx context.Context) error) error {
	recordControlPlane(ctx)
	return s.withIndependentControlPlaneWrite(ctx, fn)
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

// controlPlaneKind is the kind of a control-plane transaction, and so the
// capability that runs it.
type controlPlaneKind uint8

const (
	// controlPlaneWrite is a write at the database default isolation.
	controlPlaneWrite controlPlaneKind = iota
	// controlPlaneReadOnly is a READ ONLY read at REPEATABLE READ.
	controlPlaneReadOnly
	// controlPlaneSerializableWrite is a SERIALIZABLE write.
	controlPlaneSerializableWrite
	// controlPlaneReadCommittedWrite is a write asked for at READ COMMITTED.
	controlPlaneReadCommittedWrite
	// controlPlaneIndependentWrite is a write that commits whatever its caller
	// does: it never joins a caller's transaction.
	controlPlaneIndependentWrite
)

// controlPlaneKindOf is the kind options ask for. A read-only transaction is
// a read whatever isolation it names: every control-plane read is a snapshot.
func controlPlaneKindOf(options pgx.TxOptions) controlPlaneKind {
	if options.AccessMode == pgx.ReadOnly {
		return controlPlaneReadOnly
	}
	switch options.IsoLevel {
	case pgx.Serializable:
		return controlPlaneSerializableWrite
	case pgx.ReadCommitted:
		return controlPlaneReadCommittedWrite
	}
	return controlPlaneWrite
}

// capability is the Maintenance that runs a control-plane transaction of kind.
func (s *PostgresStore) capability(kind controlPlaneKind) *scopedpostgres.Maintenance {
	switch kind {
	case controlPlaneReadOnly:
		return s.controlPlaneRead
	case controlPlaneSerializableWrite:
		return s.controlPlaneSerializable
	case controlPlaneReadCommittedWrite, controlPlaneIndependentWrite:
		return s.controlPlaneIndependent
	}
	return s.controlPlane
}

// joinsControlPlane reports whether a control-plane transaction of kind asked
// with ctx joins the one ctx already carries rather than opening its own.
//
// Every pairing of a caller's control-plane transaction (outer) and one asked
// inside it (inner):
//
//   - the same kind: joins. The outer transaction has the isolation and the
//     access the inner one asks for, and opening a second transaction on the
//     same capability is what the library refuses (WithoutNestedTransactions).
//     The retry loops do not retry a joined transaction: a serialization
//     failure aborted their caller's, which only their caller can retry.
//   - a different kind: opens its own transaction, on the capability of its
//     kind, as it did on main. A read inside a write is a snapshot of what is
//     committed, which does not see the write's uncommitted rows; a write
//     inside a read commits on its own.
//   - an independent write: never joins. Inside a READ COMMITTED write it is
//     refused (ErrNestedTransaction): the two share a capability, and nothing
//     asks for one inside the other.
func (s *PostgresStore) joinsControlPlane(ctx context.Context, kind controlPlaneKind) bool {
	if kind == controlPlaneIndependentWrite {
		return false
	}
	bound, ok := txbind.Lookup(ctx)
	if !ok || bound.Pool != txbind.ControlPlane {
		return false
	}
	capability := s.capability(kind)
	return capability != nil && bound.Capability == any(capability)
}

// withControlPlaneTx runs fn in one control-plane transaction of the kind
// options ask for, joining the one ctx carries when joinsControlPlane says so.
func (s *PostgresStore) withControlPlaneTx(ctx context.Context, options pgx.TxOptions, fn func(ctx context.Context) error) error {
	return s.withControlPlaneKind(ctx, controlPlaneKindOf(options), fn)
}

func (s *PostgresStore) withControlPlaneKind(ctx context.Context, kind controlPlaneKind, fn func(ctx context.Context) error) error {
	if s.joinsControlPlane(ctx, kind) {
		return fn(ctx)
	}
	return withControlPlaneTxOn(ctx, s.capability(kind), kind == controlPlaneReadOnly, fn)
}

// withIndependentControlPlaneWrite runs fn in a control-plane write of its own
// that commits, or not, whatever the transaction its caller holds does: for a
// write whose effect must outlive its caller's rollback.
func (s *PostgresStore) withIndependentControlPlaneWrite(ctx context.Context, fn func(ctx context.Context) error) error {
	return s.withControlPlaneKind(ctx, controlPlaneIndependentWrite, fn)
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
			return fn(txbind.BindControlPlaneOn(ctx, tx, maintenance))
		})
	}
	writer, err := maintenance.Writer(ctx)
	if err != nil {
		return err
	}
	return writer.InTransaction(ctx, func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		return fn(txbind.BindControlPlaneOn(ctx, tx, maintenance))
	})
}
