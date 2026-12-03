package infra

import (
	"accounts/pkg/auth"
	"accounts/pkg/infra/internal/txbind"
	"context"
	"runtime"
	"sync"
	"sync/atomic"

	"errors"

	"github.com/codefly-dev/core/wool"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
)

const (
	// tenantDatabaseRole is the only role a request connection may hold.
	tenantDatabaseRole = "app_tenant"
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

// bindRequestScopeSQL binds both halves of a request scope for the current
// transaction only, under both generations of the two setting names. Every
// request transaction binds all four, the empty string for the half it does not
// carry, so a session-level binding left on the connection is never visible
// inside it: an org transaction cannot read a previous user's sessions or
// mfa_devices, nor a user transaction a previous tenant's rows. Binding the
// retired names to the same values is what keeps that true inside the window —
// a transaction that cleared only the library's half would otherwise fall
// through to whatever the retired one still held.
//
// The policies compare the settings as text and the SECURITY DEFINER operations
// map an empty setting to NULL through NULLIF, so an empty binding matches
// nothing, as an unset one does. Under migration 66 the comparison reads the
// library's name through NULLIF and falls through to the retired one, which
// preserves that exactly: both arms empty is a false predicate, not an absent
// one.
const bindRequestScopeSQL = "SELECT set_config('" + TenantScopeSetting + "', $1, true), set_config('" + UserScopeSetting + "', $2, true), " +
	"set_config('" + LegacyTenantScopeSetting + "', $1, true), set_config('" + LegacyUserScopeSetting + "', $2, true)"

// bindRequestScope binds orgID and userID, either possibly empty, for tx.
func bindRequestScope(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	_, err := tx.Exec(ctx, bindRequestScopeSQL, orgID, userID)
	return err
}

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

// WithOrgTx opens one write unit bound to the organization and no user.
// Reads needing a snapshot use WithOrgReadSnapshot; a read inside a write unit
// reuses the write transaction so its invariants and mutations remain atomic.
func (s *PostgresStore) WithOrgTx(ctx context.Context, orgID string, fn func(context.Context) error) error {
	if orgID == "" {
		return errEmptyOrgID
	}
	if snapshot, ok := ctx.Value(sourceReadSnapshotKey{}).(sourceReadSnapshot); ok {
		_, owner, _ := auth.VerifiedDatabaseIdentity(ctx)
		if err := auth.RequireVerifiedDatabaseScope(ctx, orgID, owner); err != nil {
			return err
		}
		return fn(txbind.BindRequest(ctx, snapshot.tx, snapshot.orgID, ""))
	}
	atomic.AddInt64(&orgTxCount, 1)
	return s.withRequestTx(ctx, s.requests, orgID, "", false, fn)
}

// WithOrgReadSnapshot runs one tenant read on the read-only login under
// REPEATABLE READ. No callback owns the transaction's commit or rollback.
func (s *PostgresStore) WithOrgReadSnapshot(ctx context.Context, orgID string, fn func(context.Context) error) error {
	if orgID == "" {
		return errEmptyOrgID
	}
	return s.withRequestTx(ctx, s.requestSnapshots, orgID, "", true, fn)
}

type errString string

func (e errString) Error() string { return string(e) }

const errEmptyOrgID errString = "WithOrgTx: orgID is required"
const errEmptyUserID errString = "WithUserTx: userID is required"

// WithUserTx binds a personal operation independently of an organization.
// The library clears the tenant and both scope aliases before the callback.
func (s *PostgresStore) WithUserTx(ctx context.Context, userID string, fn func(context.Context) error) error {
	if userID == "" {
		return errEmptyUserID
	}
	return s.withRequestTx(ctx, s.requests, "", userID, false, fn)
}

func (s *PostgresStore) withRequestTx(ctx context.Context, store *scopedpostgres.Store, orgID, userID string, read bool, fn func(context.Context) error) error {
	if store == nil {
		return errors.New("request Postgres capability is unavailable")
	}
	access := scopedpostgres.ReadWrite
	if read {
		access = scopedpostgres.Read
	}
	capability, err := store.Capability(scopedpostgres.Binding{
		Principal: "service:accounts", Reach: []string{"request"},
		RequestScope: &scopedpostgres.RequestScope{TenantID: orgID, UserID: userID},
		Mode:         scopedpostgres.Privileged, Access: access,
	})
	if err != nil {
		return err
	}
	bound := capability.Context(ctx)
	if read {
		return store.Read(bound, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
			return fn(txbind.BindRequest(ctx, tx, orgID, userID))
		})
	}
	return store.Write(bound, func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		return fn(txbind.BindRequest(ctx, tx, orgID, userID))
	})
}

// WithControlPlane records and executes explicitly admitted cross-tenant work.
// The capability selects its role and clears all request scope in the library.
func (s *PostgresStore) WithControlPlane(ctx context.Context, fn func(context.Context) error) error {
	recordControlPlane(ctx)
	return s.withControlPlaneTx(ctx, pgx.TxOptions{}, fn)
}

// WithControlPlaneReadSnapshot answers one cross-tenant question from one
// read-only REPEATABLE READ snapshot.
func (s *PostgresStore) WithControlPlaneReadSnapshot(ctx context.Context, fn func(context.Context) error) error {
	recordControlPlane(ctx)
	return s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, fn)
}

func (s *PostgresStore) withControlPlaneTx(ctx context.Context, options pgx.TxOptions, fn func(context.Context) error) error {
	maintenance := s.controlPlane
	switch options.IsoLevel {
	case pgx.Serializable:
		maintenance = s.controlPlaneSerializable
	case pgx.RepeatableRead:
		maintenance = s.controlPlaneSnapshot
	}
	return withControlPlaneTxOn(ctx, maintenance, options, fn)
}

func withControlPlaneTxOn(ctx context.Context, maintenance *scopedpostgres.Maintenance, options pgx.TxOptions, fn func(context.Context) error) error {
	if maintenance == nil {
		return errors.New("control-plane Postgres capability is unavailable")
	}
	if options.AccessMode == pgx.ReadOnly {
		reader, err := maintenance.Reader(ctx)
		if err != nil {
			return err
		}
		return reader.InTransaction(ctx, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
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
