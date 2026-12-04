package infra

import (
	"context"
	"fmt"

	"accounts/pkg/business"
	"accounts/pkg/infra/internal/txbind"
)

// Scoped is a Store handle bound to a principal Identity. Every call runs inside
// a single transaction pre-seeded with that identity's RLS context —
// codefly.current_user_id and/or codefly.current_tenant_id — or, for
// business.System(), the
// explicit app_control_plane role. This is how RLS context gets
// established: once, from the identity, instead of each call site reaching for
// WithUserTx / WithOrgTx / WithControlPlane.
//
// Only tenant/user-scoped reads and writes belong on Scoped. Truly-global
// lookups (JWKS, version, cross-tenant scans like GetAPIKeyByHash) stay on the
// base PostgresStore and span tenants explicitly via As(business.System()).
type Scoped struct {
	store *PostgresStore
	id    business.Identity
}

// As returns a Store handle that acts as the given identity. Returns the
// business.Scoped interface (which *Scoped implements) so the business layer can
// call it through the Store interface without an import cycle.
func (s *PostgresStore) As(id business.Identity) business.Scoped {
	return &Scoped{store: s, id: id}
}

// Identity is the principal this handle acts as.
func (sc *Scoped) Identity() business.Identity { return sc.id }

// Within runs fn in one transaction carrying this identity's RLS context. Domain
// methods on Scoped (added per slice in the migration) delegate to it so they
// inherit the identity's row visibility automatically.
//
// One tx sets both vars directly — WithOrgTx/WithUserTx each open their own tx
// and must not be nested (see tenant_tx.go's no-nesting rule). System() delegates
// to the audited WithControlPlane.
//
// Within joins a transaction already on ctx only when that transaction carries
// exactly the identity's authority: System() joins a control-plane transaction,
// and a tenant or user identity a request transaction bound for exactly its own
// org and user. Any other pairing is refused rather than joined — a tenant
// identity inside a control-plane transaction would run as app_control_plane
// with no org or user bound, across every tenant; System() inside a request
// transaction would silently run as app_tenant; and an identity inside a
// request transaction bound for another org or user would read that org's or
// user's rows, since an id-only lookup such as GetPrincipal filters by nothing
// but the transaction's own binding.
func (sc *Scoped) Within(ctx context.Context, fn func(ctx context.Context) error) error {
	// Nesting-safe: if a tx is already on ctx (an outer As().Within or With*Tx),
	// reuse it — the outer scope already established the RLS context, and opening
	// a second tx would deadlock under pool pressure (see tenant_tx.go's
	// no-nesting rule). Lets leaf methods wrap in Within without caring whether a
	// caller already opened a tx.
	if bound, ok := txbind.Lookup(ctx); ok {
		if want := sc.pool(); bound.Pool != want {
			return fmt.Errorf("store: %s cannot join the %s transaction already on this context; it runs only inside a %s transaction", sc.describe(), bound.Pool, want)
		}
		// The identity's ids stay out of the error: it can reach a log line.
		if !sc.id.IsSystem() && (bound.OrgID != sc.id.OrgID || bound.UserID != sc.id.UserID) {
			return fmt.Errorf("store: %s cannot join the request transaction already on this context; it is bound for a different org or user", sc.describe())
		}
		return fn(ctx)
	}
	if sc.id.IsSystem() {
		return sc.store.WithControlPlane(ctx, fn)
	}
	// One write transaction of the request Store bound to this identity's
	// org and user, clearing whichever it lacks, as WithOrgTx/WithUserTx bind
	// theirs, so existing Store methods pick up the tx through
	// getQueryExecutor and a nested Within for the same identity joins it.
	return sc.store.requestWrite(ctx, sc.id.OrgID, sc.id.UserID, fn)
}

// pool is the pool whose transaction carries this identity's authority.
func (sc *Scoped) pool() txbind.Pool {
	if sc.id.IsSystem() {
		return txbind.ControlPlane
	}
	return txbind.Request
}

func (sc *Scoped) describe() string {
	if sc.id.IsSystem() {
		return "System()"
	}
	return "a tenant or user identity"
}

// ----------------------------------------------------------------------------
// principals / org slice — first methods migrated onto Scoped (RLS migration
// Step 2). Each runs the existing Store query inside this identity's context, so
// the org-gated tables (organization_members) are visible to a real principal
// instead of failing closed under a bare connection.
// ----------------------------------------------------------------------------

// ListPrincipals lists the principals in this identity's org, RLS enforced.
// kind "" returns all kinds — humans surface via the organization_members join,
// which is RLS-gated on codefly.current_tenant_id (supplied by the identity).
func (sc *Scoped) ListPrincipals(ctx context.Context, kind string, pageSize int32, pageToken string) ([]*business.Principal, string, error) {
	var out []*business.Principal
	var next string
	err := sc.Within(ctx, func(ctx context.Context) error {
		var e error
		out, next, e = sc.store.ListPrincipals(ctx, sc.id.OrgID, kind, pageSize, pageToken)
		return e
	})
	return out, next, err
}

// AddOrgMember adds a membership row to this identity's org. organization_members
// is RLS-gated (org_id = codefly.current_tenant_id); the identity's OrgID satisfies the
// WITH CHECK, so no bypass is needed for a tenant-scoped caller.
func (sc *Scoped) AddOrgMember(ctx context.Context, userID, role string) error {
	return sc.Within(ctx, func(ctx context.Context) error {
		return sc.store.AddOrgMember(ctx, sc.id.OrgID, userID, role)
	})
}

// GetPrincipal reads a principal by id under this identity's RLS context.
func (sc *Scoped) GetPrincipal(ctx context.Context, id string) (*business.Principal, error) {
	var p *business.Principal
	err := sc.Within(ctx, func(ctx context.Context) error {
		var e error
		p, e = sc.store.GetPrincipal(ctx, id)
		return e
	})
	return p, err
}

// GetAgentPrincipal reads an agent principal under this identity's RLS context.
func (sc *Scoped) GetAgentPrincipal(ctx context.Context, orgID, agentIdentifier string) (*business.Principal, error) {
	var p *business.Principal
	err := sc.Within(ctx, func(ctx context.Context) error {
		var e error
		p, e = sc.store.GetAgentPrincipal(ctx, orgID, agentIdentifier)
		return e
	})
	return p, err
}

// CreateAgentPrincipal inserts an agent principal under this identity's RLS
// context (the org's WITH CHECK is satisfied by a tenant-scoped identity).
func (sc *Scoped) CreateAgentPrincipal(ctx context.Context, p *business.Principal) error {
	return sc.Within(ctx, func(ctx context.Context) error {
		return sc.store.CreateAgentPrincipal(ctx, p)
	})
}

// RevokePrincipal revokes a principal under this identity's RLS context.
func (sc *Scoped) RevokePrincipal(ctx context.Context, id, reason string) error {
	return sc.Within(ctx, func(ctx context.Context) error {
		return sc.store.RevokePrincipal(ctx, id, reason)
	})
}

// DisableAgentPrincipal reversibly suspends an agent under this identity's RLS
// context. The bool reports whether this call flipped the row (see
// PostgresStore.DisableAgentPrincipal) so the caller audits the transition once.
func (sc *Scoped) DisableAgentPrincipal(ctx context.Context, id, reason string) (bool, error) {
	var transitioned bool
	err := sc.Within(ctx, func(ctx context.Context) error {
		var e error
		transitioned, e = sc.store.DisableAgentPrincipal(ctx, id, reason)
		return e
	})
	return transitioned, err
}

// EnableAgentPrincipal lifts a reversible suspension under this identity's RLS
// context. The bool reports whether a suspension was actually lifted.
func (sc *Scoped) EnableAgentPrincipal(ctx context.Context, id string) (bool, error) {
	var transitioned bool
	err := sc.Within(ctx, func(ctx context.Context) error {
		var e error
		transitioned, e = sc.store.EnableAgentPrincipal(ctx, id)
		return e
	})
	return transitioned, err
}
