package infra

// The authority core's store over accounts' Postgres.
//
// codefly-dev/authority's authority-core decides every operation of the host
// interfaces; this file is where accounts keeps what it decides. The core's
// own records (composed modules and their tombstones, installations, role
// grants, delegations, grant epochs, owner-aware revisions and consumed
// single-use nonces) live in the authority_core_* relations of migration 56,
// control-plane only: the core is the platform's authority and decides across
// organizations (a module delivered is installed at every one). Identity is
// accounts' own and is only read here: organizations, memberships, teams, and
// the name of the organisation role that lets a member administer. An
// organisation role reaches no module, so accounts' RBAC (role assignments,
// scope grants) is never handed to the core.
// The organization's authorization revision is accounts' own lever, so every
// RBAC change accounts records already revokes what the core issued.
//
// Read runs at REPEATABLE READ, READ ONLY; Write at SERIALIZABLE, retried on a
// serialization failure and reported as authority.ErrConflict when it keeps
// conflicting. Both run under the control-plane role.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"accounts/pkg/business"
)

// authorityCoreAttempts bounds how often a conflicting write is retried.
const authorityCoreAttempts = 8

// AuthorityCoreStore is the core's Store over this host's Postgres.
type AuthorityCoreStore struct {
	s             *PostgresStore
	consent       business.ModuleConsent
	hostSolutions bool
}

var _ authority.Store = AuthorityCoreStore{}

// AuthorityCore is the core's store over this database, reading a module
// installation's consent as allowing every binding as delivered: for the
// store contract's tests. A host serves through AuthorityCoreWithConsent.
func (s *PostgresStore) AuthorityCore() authority.Store { return AuthorityCoreStore{s: s} }

// AuthorityCoreWithConsent is the core's store over this database, answering
// what each module installation's consent allows (business.ModuleConsent).
func (s *PostgresStore) AuthorityCoreWithConsent(consent business.ModuleConsent) authority.Store {
	return AuthorityCoreStore{s: s, consent: consent, hostSolutions: true}
}

// Read runs fn over one consistent snapshot: the question's own, when ctx
// carries one (WithAuthoritySnapshot), else a transaction of its own.
func (c AuthorityCoreStore) Read(ctx context.Context, fn func(authority.Tx) error) error {
	if snap := snapshotOf(ctx, c.s); snap != nil {
		if err := fn(coreTx{ctx: snap.ctx, q: snap.reads, consent: c.consent, hostSolutions: c.hostSolutions}); err != nil {
			return err
		}
		// A statement that failed during this Read fails it, whatever fn made
		// of it, as its own COMMIT did when it had one: a source that set the
		// failure aside never decides from what is left.
		return snap.reads.failure()
	}
	recordControlPlane(ctx)
	return c.s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context) error {
		return fn(coreTx{ctx: ctx, q: c.s.getQueryExecutor(ctx), consent: c.consent, hostSolutions: c.hostSolutions})
	})
}

// Write runs fn as one serializable transaction, retrying it on a
// serialization failure; fn is free of other effects, as the Store contract
// requires.
func (c AuthorityCoreStore) Write(ctx context.Context, fn func(authority.Tx) error) error {
	if snap := snapshotOf(ctx, c.s); snap != nil {
		// Whatever the question reads from the moment it writes is read
		// fresh: set before the write, so no read while it commits, or after
		// it, is answered from the state before it.
		snap.ended.Store(true)
	}
	recordControlPlane(ctx)
	write := func(ctx context.Context) error {
		return fn(coreTx{ctx: ctx, q: c.s.getQueryExecutor(ctx), write: true, consent: c.consent, hostSolutions: c.hostSolutions})
	}
	// Inside a caller's SERIALIZABLE control-plane transaction the write joins
	// it, and a serialization failure there aborted the caller's transaction:
	// only the caller can retry it.
	if c.s.joinsControlPlane(ctx, controlPlaneSerializableWrite) {
		return write(ctx)
	}
	var err error
	for attempt := range authorityCoreAttempts {
		err = c.s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable}, write)
		if !serializationFailure(err) {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	return fmt.Errorf("%w: %w", authority.ErrConflict, err)
}

func serializationFailure(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
}

type coreTx struct {
	ctx           context.Context
	q             QueryExecutor
	write         bool
	consent       business.ModuleConsent
	hostSolutions bool
}

// Context is the context this transaction's writes bind to: what the host's
// journal records its audit in.
func (t coreTx) Context() context.Context { return t.ctx }

func coreMissing(what, id string) error { return fmt.Errorf("%s %q: %w", what, id, domain.ErrNotFound) }

func (t coreTx) mustWrite() error {
	if !t.write {
		return errors.New("authority core: a write inside Read")
	}
	return nil
}

// asUUID is id when it is a UUID; identity ids are UUIDs here, so anything
// else names nothing.
func asUUID(id string) (uuid.UUID, bool) {
	parsed, err := uuid.Parse(id)
	return parsed, err == nil
}

// --- identity, read only ----------------------------------------------------

func (t coreTx) Organizations() ([]domain.Organization, error) {
	rows, err := t.q.Query(t.ctx, `SELECT id::text, name FROM public.organizations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Organization, error) {
		var o domain.Organization
		return o, row.Scan(&o.ID, &o.Name)
	})
}

func (t coreTx) Organization(id string) (domain.Organization, error) {
	org, ok := asUUID(id)
	if !ok {
		return domain.Organization{}, coreMissing("organization", id)
	}
	o := domain.Organization{ID: id}
	err := t.q.QueryRow(t.ctx, `SELECT name FROM public.organizations WHERE id = $1`, org).Scan(&o.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Organization{}, coreMissing("organization", id)
	}
	return o, err
}

// Person answers whether id names a person of this host at all.
func (t coreTx) Person(id string) (domain.Person, error) {
	user, ok := asUUID(id)
	if !ok {
		return domain.Person{}, coreMissing("person", id)
	}
	var exists bool
	if err := t.q.QueryRow(t.ctx, `SELECT EXISTS (SELECT 1 FROM public.users WHERE uuid = $1)`, user).Scan(&exists); err != nil {
		return domain.Person{}, err
	}
	if !exists {
		return domain.Person{}, coreMissing("person", id)
	}
	return domain.Person{ID: id}, nil
}

// Member is a person as a member of one organization: their teams there and
// the organisation role they administer by, if any (memberRoles).
func (t coreTx) Member(organization, id string) (domain.Person, error) {
	if _, ok := asUUID(id); !ok {
		// An empty or malformed id names nobody; it must never read as "every
		// member" below.
		return domain.Person{}, coreMissing("member of "+organization, id)
	}
	people, err := t.members(organization, id)
	if err != nil {
		return domain.Person{}, err
	}
	if len(people) == 0 {
		return domain.Person{}, coreMissing("member of "+organization, id)
	}
	return people[0], nil
}

// TeamExists reads the authoritative directory in the same canonical transaction.
// Empty teams exist independently of memberships; deleted or foreign teams do not.
func (t coreTx) TeamExists(organization, id string) (bool, error) {
	org, okOrg := asUUID(organization)
	team, okTeam := asUUID(id)
	if !okOrg || !okTeam {
		// A malformed id names no team; it is an absent entry, not a storage failure.
		return false, nil
	}
	var exists bool
	err := t.q.QueryRow(t.ctx, `SELECT EXISTS (SELECT 1 FROM public.teams WHERE org_id = $1 AND id = $2)`, org, team).Scan(&exists)
	return exists, err
}

func (t coreTx) People(organization string) ([]domain.Person, error) {
	return t.members(organization, "")
}

// members reads an organization's members, or the one person named. A
// suspended user is none: what they hold (roles, delegations) is theirs again
// when the account is, and answers nothing meanwhile.
func (t coreTx) members(organization, person string) ([]domain.Person, error) {
	org, ok := asUUID(organization)
	if !ok {
		return nil, nil
	}
	var only *uuid.UUID
	if person != "" {
		user, ok := asUUID(person)
		if !ok {
			return nil, nil
		}
		only = &user
	}
	rows, err := t.q.Query(t.ctx, `
		SELECT m.user_id::text, m.role,
		       COALESCE((SELECT array_agg(tm.team_id::text ORDER BY tm.team_id)
		                   FROM public.team_members tm JOIN public.teams tt ON tt.id = tm.team_id
		                  WHERE tm.user_id = m.user_id AND tt.org_id = m.org_id), ARRAY[]::text[])
		  FROM public.organization_members m
		 WHERE m.org_id = $1 AND ($2::uuid IS NULL OR m.user_id = $2)
		   AND EXISTS (SELECT 1 FROM public.users u WHERE u.uuid = m.user_id AND u.status = 'active')
		 ORDER BY m.user_id`, org, only)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Person, error) {
		p := domain.Person{Organization: organization}
		var membership string
		if err := row.Scan(&p.ID, &membership, &p.Teams); err != nil {
			return p, err
		}
		p.Roles = memberRoles(membership)
		return p, nil
	})
}

// The organisation roles a member holds, as the core reads them: the
// membership role that administers ("owner" or "admin"), normalized to the
// core's single administrative role, "admin", and nothing else. An
// organisation role decides administration only (members, teams,
// installations, grants) and reaches no module, so a member's role
// assignments and scope grants are this host's own business and are never
// handed to the core: a person reaches a module only through a role on an
// installation (RoleGrants).
func memberRoles(membership string) []string {
	if membership == "owner" || membership == "admin" {
		return []string{domain.AdminRole}
	}
	return nil
}

// --- modules and tombstones -------------------------------------------------

// moduleDocument is a module's declarations as stored.
type moduleDocument struct {
	ResourceKinds    []storedScope                       `json:"resource_kinds,omitempty"`
	Bindings         map[string]storedBinding            `json:"bindings,omitempty"`
	Roles            map[string][]storedScope            `json:"roles,omitempty"`
	AudienceRoles    map[string]map[string][]storedScope `json:"audience_roles,omitempty"`
	OwnedRoles       map[string][]storedScope            `json:"owned_roles,omitempty"`
	OwnerAware       bool                                `json:"owner_aware,omitempty"`
	Methods          map[string]storedMethod             `json:"methods,omitempty"`
	HasRoles         bool                                `json:"has_roles,omitempty"`
	HasMethods       bool                                `json:"has_methods,omitempty"`
	InstallationRole string                              `json:"installation_role,omitempty"`
	EdgeDependencies []domain.EdgeDependency             `json:"edge_dependencies,omitempty"`
	// SharedKinds are the kinds the module declares unowned, issued
	// unselected (domain.Module.SharedKinds).
	SharedKinds []string `json:"shared_kinds,omitempty"`
	// Through are, per role then binding, what a role names through one of
	// the module's bindings (domain.Module.Through); Roles holds them too.
	Through map[string]map[string][]storedScope `json:"through,omitempty"`
	// SourceGovernance are the scopes that govern a source tied to an
	// installation (domain.Module.SourceGovernance). Kept with the approved
	// declaration, so a store that dropped them would leave every approved
	// target governing no source.
	SourceGovernance []storedScope `json:"source_governance,omitempty"`
	// Dependencies are the service dependencies the module declares
	// (domain.Module.Dependencies), in the order it declares them. Kept with
	// the delivered and the approved declaration alike: a store that dropped
	// them would keep an approved declaration that grants no dependency.
	Dependencies []storedDependency `json:"dependencies,omitempty"`
	// Source is the digest of the signed documents the declaration was read
	// from (domain.Module.Source): whether reading it again is a re-read of
	// that delivery or another delivery at the same generation.
	Source string `json:"source,omitempty"`
	// Enforcement is the enforcement profile the declaration names
	// (domain.Module.Enforcement). Kept with the delivered declaration, so a
	// restart turns no module in-process and drops no profile, and with the
	// approved one, so what an installation approved reads back as approved.
	// Omitted when empty: a declaration kept before the field existed names
	// none, and reads back so.
	Enforcement string `json:"enforcement,omitempty"`
}

type storedScope struct {
	Kind    string   `json:"kind"`
	Actions []string `json:"actions,omitempty"`
	IDs     []string `json:"ids,omitempty"`
	Owner   string   `json:"owner,omitempty"`
}

type storedBinding struct {
	Audience string        `json:"audience"`
	Invoke   []storedScope `json:"invoke,omitempty"`
	Headless []storedScope `json:"headless,omitempty"`
	Lookup   []storedScope `json:"lookup,omitempty"`
}

type storedDependency struct {
	Method  string        `json:"method"`
	Binding string        `json:"binding"`
	Scopes  []storedScope `json:"scopes,omitempty"`
}

type storedMethod struct {
	Requires         []storedScope `json:"requires,omitempty"`
	AnyCheckedCaller bool          `json:"any_checked_caller,omitempty"`
	// FreshnessSeconds is the method's declared freshness
	// (domain.MethodPolicy.FreshnessSeconds): on the approved declaration it
	// is what an administrator approved, which is what a check is answered
	// (authority.Service.ReusableFor). A store that dropped it would answer
	// every method as declaring none. Omitted when zero, as a declaration
	// kept before the field existed reads.
	FreshnessSeconds uint32 `json:"freshness_seconds,omitempty"`
}

func storeScopes(in []*basev1.WorkScopeV1) []storedScope {
	out := make([]storedScope, 0, len(in))
	for _, sc := range in {
		out = append(out, storedScope{Kind: sc.GetResourceKind(), Actions: slices.Clone(sc.GetActions()), IDs: slices.Clone(sc.GetResourceIds()), Owner: sc.GetResourceOwnerId()})
	}
	return out
}

func loadScopes(in []storedScope) []*basev1.WorkScopeV1 {
	if in == nil {
		return nil
	}
	out := make([]*basev1.WorkScopeV1, 0, len(in))
	for _, sc := range in {
		out = append(out, &basev1.WorkScopeV1{ResourceKind: sc.Kind, Actions: slices.Clone(sc.Actions), ResourceIds: slices.Clone(sc.IDs), ResourceOwnerId: sc.Owner})
	}
	return out
}

// mapRoleScopes preserves both addressing keys across storage conversion.
// Older documents omit the map entirely.
func mapRoleScopes[A, B any](in map[string]map[string][]A, convert func([]A) []B) map[string]map[string][]B {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]map[string][]B, len(in))
	for role, targets := range in {
		out[role] = make(map[string][]B, len(targets))
		for target, scopes := range targets {
			out[role][target] = convert(scopes)
		}
	}
	return out
}

func encodeModule(m domain.Module) ([]byte, error) {
	doc := moduleDocument{ResourceKinds: storeScopes(m.ResourceKinds), OwnerAware: m.OwnerAware, HasRoles: m.Roles != nil, HasMethods: m.Methods != nil,
		InstallationRole: m.InstallationRole, EdgeDependencies: m.EdgeDependencies, SharedKinds: m.SharedKinds,
		SourceGovernance: storeScopes(m.SourceGovernance), Source: m.Source, Enforcement: m.Enforcement}
	doc.AudienceRoles = mapRoleScopes(m.AudienceRoles, storeScopes)
	doc.Through = mapRoleScopes(m.Through, storeScopes)
	if len(m.Bindings) > 0 {
		doc.Bindings = map[string]storedBinding{}
		for id, b := range m.Bindings {
			doc.Bindings[id] = storedBinding{Audience: b.Audience, Invoke: storeScopes(b.InvokeScopes), Headless: storeScopes(b.HeadlessScopes), Lookup: storeScopes(b.LookupScopes)}
		}
	}
	if len(m.Roles) > 0 {
		doc.Roles = map[string][]storedScope{}
		for name, scopes := range m.Roles {
			doc.Roles[name] = storeScopes(scopes)
		}
	}
	if len(m.OwnedRoles) > 0 {
		doc.OwnedRoles = map[string][]storedScope{}
		for name, scopes := range m.OwnedRoles {
			doc.OwnedRoles[name] = storeScopes(scopes)
		}
	}
	if len(m.Methods) > 0 {
		doc.Methods = map[string]storedMethod{}
		for method, p := range m.Methods {
			doc.Methods[method] = storedMethod{Requires: storeScopes(p.Requires), AnyCheckedCaller: p.AnyCheckedCaller, FreshnessSeconds: p.FreshnessSeconds}
		}
	}
	for _, d := range m.Dependencies {
		doc.Dependencies = append(doc.Dependencies, storedDependency{Method: d.Method, Binding: d.Binding, Scopes: storeScopes(d.Scopes)})
	}
	return json.Marshal(doc)
}

func decodeModule(m *domain.Module, raw []byte) error {
	var doc moduleDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("module %s: stored declarations do not read: %w", m.Name, err)
	}
	m.ResourceKinds, m.OwnerAware = loadScopes(doc.ResourceKinds), doc.OwnerAware
	m.InstallationRole, m.EdgeDependencies, m.SharedKinds = doc.InstallationRole, doc.EdgeDependencies, doc.SharedKinds
	m.SourceGovernance, m.Source, m.Enforcement = loadScopes(doc.SourceGovernance), doc.Source, doc.Enforcement
	m.AudienceRoles = mapRoleScopes(doc.AudienceRoles, loadScopes)
	m.Through = mapRoleScopes(doc.Through, loadScopes)
	m.Dependencies = nil
	for _, d := range doc.Dependencies {
		m.Dependencies = append(m.Dependencies, domain.ServiceDependency{Method: d.Method, Binding: d.Binding, Scopes: loadScopes(d.Scopes)})
	}
	m.Bindings = map[string]domain.Binding{}
	for id, b := range doc.Bindings {
		m.Bindings[id] = domain.Binding{ID: id, Audience: b.Audience, InvokeScopes: loadScopes(b.Invoke), HeadlessScopes: loadScopes(b.Headless), LookupScopes: loadScopes(b.Lookup)}
	}
	if doc.HasRoles || len(doc.Roles) > 0 {
		m.Roles = map[string][]*basev1.WorkScopeV1{}
		for name, scopes := range doc.Roles {
			m.Roles[name] = loadScopes(scopes)
		}
	}
	m.OwnedRoles = map[string][]*basev1.WorkScopeV1{}
	for name, scopes := range doc.OwnedRoles {
		m.OwnedRoles[name] = loadScopes(scopes)
	}
	if doc.HasMethods || len(doc.Methods) > 0 {
		m.Methods = map[string]domain.MethodPolicy{}
		for method, p := range doc.Methods {
			m.Methods[method] = domain.MethodPolicy{Requires: loadScopes(p.Requires), AnyCheckedCaller: p.AnyCheckedCaller, FreshnessSeconds: p.FreshnessSeconds}
		}
	}
	return nil
}

const coreModuleColumns = `name, principal, kind, generation, stand_in, declarations`

func scanCoreModule(row pgx.Row) (domain.Module, error) {
	var m domain.Module
	var generation int64
	var raw []byte
	if err := row.Scan(&m.Name, &m.Principal, &m.Kind, &generation, &m.StandIn, &raw); err != nil {
		return m, err
	}
	m.Generation = uint64(generation)
	return m, decodeModule(&m, raw)
}

func (t coreTx) moduleWhere(clause, what, id string) (domain.Module, error) {
	m, err := scanCoreModule(t.q.QueryRow(t.ctx, `SELECT `+coreModuleColumns+` FROM public.authority_core_modules WHERE `+clause, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Module{}, coreMissing(what, id)
	}
	return m, err
}

func (t coreTx) Module(principal string) (domain.Module, error) {
	return t.moduleWhere(`principal = $1`, "audience", principal)
}

func (t coreTx) ModuleNamed(name string) (domain.Module, error) {
	return t.moduleWhere(`name = $1`, "module", name)
}

func (t coreTx) Modules() ([]domain.Module, error) {
	rows, err := t.q.Query(t.ctx, `SELECT `+coreModuleColumns+` FROM public.authority_core_modules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Module, error) { return scanCoreModule(row) })
}

func (t coreTx) PutModule(m domain.Module) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	raw, err := encodeModule(m)
	if err != nil {
		return err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_modules (name, principal, kind, generation, stand_in, declarations)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (name) DO UPDATE SET principal = EXCLUDED.principal, kind = EXCLUDED.kind, generation = EXCLUDED.generation,
		       stand_in = EXCLUDED.stand_in, declarations = EXCLUDED.declarations`,
		m.Name, m.Principal, m.Kind, int64(m.Generation), m.StandIn, raw)
	return err
}

// ApprovedModule and PutApprovedModule keep the declaration an installation's
// consent approved, per module, generation and offer digest
// (authority_core_approved_modules, migrations 68 and 78): the core writes one
// whenever a consent is taken or advances and reads it to decide what a holder
// holds while the consent is behind the delivered generation, or approved a
// reading of it the core has read again since (RereadModule). A generation no
// active consent names may be dropped; this store keeps every one it was
// given. A kept declaration is never replaced: one is keyed by the offer
// digest of the declaration as this store answers it, so writing the same
// one again changes nothing and the control plane holds no UPDATE on the
// table. A row kept before migration 78 carries no digest and is answered by
// the one its declaration computes to.
func (t coreTx) ApprovedModule(name string, generation uint64, digest string) (domain.Module, error) {
	rows, err := t.q.Query(t.ctx, `SELECT `+coreModuleColumns+`, offer_digest FROM public.authority_core_approved_modules
		WHERE name = $1 AND generation = $2 AND ($3 = '' OR offer_digest IN ($3, '')) ORDER BY offer_digest DESC`, name, int64(generation), digest)
	if err != nil {
		return domain.Module{}, err
	}
	kept, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (approvedRow, error) {
		var r approvedRow
		var generation int64
		var raw []byte
		if err := row.Scan(&r.m.Name, &r.m.Principal, &r.m.Kind, &generation, &r.m.StandIn, &raw, &r.digest); err != nil {
			return r, err
		}
		r.m.Generation = uint64(generation)
		return r, decodeModule(&r.m, raw)
	})
	if err != nil {
		return domain.Module{}, err
	}
	for _, r := range kept {
		if digest == "" || r.digest == digest {
			return r.m, nil
		}
		if computed, err := authority.OfferDigest(r.m); err != nil || computed == digest {
			return r.m, err
		}
	}
	return domain.Module{}, coreMissing("approved generation", fmt.Sprintf("%s@%d %s", name, generation, digest))
}

// approvedRow is one kept approved declaration and the digest it is keyed by.
type approvedRow struct {
	m      domain.Module
	digest string
}

func (t coreTx) PutApprovedModule(m domain.Module) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	raw, err := encodeModule(m)
	if err != nil {
		return err
	}
	// Keyed as this store answers it: m as it would read back.
	written := domain.Module{Name: m.Name, Principal: m.Principal, Kind: m.Kind, Generation: m.Generation, StandIn: m.StandIn}
	if err := decodeModule(&written, raw); err != nil {
		return err
	}
	digest, err := authority.OfferDigest(written)
	if err != nil {
		return err
	}
	if _, err := t.ApprovedModule(m.Name, m.Generation, digest); err == nil || !errors.Is(err, domain.ErrNotFound) {
		return err // kept already (a row from before migration 78 included), or unreadable
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_approved_modules (name, generation, principal, kind, stand_in, declarations, offer_digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (name, generation, offer_digest) DO NOTHING`,
		m.Name, int64(m.Generation), m.Principal, m.Kind, m.StandIn, raw, digest)
	return err
}

func (t coreTx) DeleteModule(name string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_modules WHERE name = $1`, name)
	return err
}

func (t coreTx) tombstoneWhere(clause, what, id string) (domain.Tombstone, error) {
	var tomb domain.Tombstone
	var generation int64
	err := t.q.QueryRow(t.ctx, `SELECT name, principal, generation FROM public.authority_core_tombstones WHERE `+clause, id).Scan(&tomb.Name, &tomb.Principal, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Tombstone{}, coreMissing(what, id)
	}
	tomb.Generation = uint64(generation)
	return tomb, err
}

func (t coreTx) Tombstone(name string) (domain.Tombstone, error) {
	return t.tombstoneWhere(`name = $1`, "tombstone", name)
}

func (t coreTx) TombstoneByPrincipal(principal string) (domain.Tombstone, error) {
	return t.tombstoneWhere(`principal = $1`, "tombstone of principal", principal)
}

func (t coreTx) PutTombstone(tomb domain.Tombstone) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_tombstones (name, principal, generation) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET principal = EXCLUDED.principal, generation = EXCLUDED.generation`,
		tomb.Name, tomb.Principal, int64(tomb.Generation))
	return err
}

// --- installations and role grants ------------------------------------------

const coreInstallationColumns = `id, organization_id::text, target, status, revision, agent_role, principal_id, installed_by, consent, owned`

func scanCoreInstallation(row pgx.Row) (domain.Installation, error) {
	var inst domain.Installation
	var status string
	var revision int64
	var consent, owned []byte
	if err := row.Scan(&inst.ID, &inst.Organization, &inst.Target, &status, &revision, &inst.AgentRole, &inst.PrincipalID, &inst.InstalledBy, &consent, &owned); err != nil {
		return inst, err
	}
	inst.Status, inst.Revision = domain.Status(status), uint64(revision)
	if err := json.Unmarshal(consent, &inst.Consent); err != nil {
		return inst, fmt.Errorf("installation %s: stored consent does not read: %w", inst.ID, err)
	}
	inst.Owned = map[string][]string{}
	if err := json.Unmarshal(owned, &inst.Owned); err != nil {
		return inst, fmt.Errorf("installation %s: stored attachments do not read: %w", inst.ID, err)
	}
	return inst, nil
}

// A module without roles is installed by this host's own consent: its record
// is accounts' own (public.installations, kind 'module'), an administrator's
// consent within the module envelope, retired by an uninstall or by a ceiling
// that no longer allows the organization, all in accounts' own transactions.
// The core is configured with HostInstallsModules, so it reads those records as
// its installations, live, and writes one only to raise its revision when a
// redelivery narrows the module; the raise is kept beside the record
// (authority_core_module_revisions). authority_core_installations holds every
// installation the core decides: a solution's, and a module page's (a module
// declaring roles, chosen through Review and Install like a solution, before
// modules were installed by composition). A module's own record is told from
// a row the core decided by the row: the core's rows are its own, and a
// record carries the principal derived for it (moduleInstallations), never
// one stored.

// hostModules maps the principal accounts records a module's installation
// under (business.ModulePrincipalID of its name) to every composed module.
func (t coreTx) hostModules() (map[uuid.UUID]string, error) {
	rows, err := t.q.Query(t.ctx, `SELECT name FROM public.authority_core_modules WHERE kind <> 'solution'`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]string, len(names))
	for _, name := range names {
		principal, err := uuid.Parse(business.ModulePrincipalID(name))
		if err != nil {
			return nil, err
		}
		out[principal] = name
	}
	return out, nil
}

// moduleInstallations are accounts' module installation records of composed
// modules matching where (with its arguments from $2), as the core reads them.
func (t coreTx) moduleInstallations(where string, args ...any) ([]domain.Installation, error) {
	modules, err := t.hostModules()
	if err != nil || len(modules) == 0 {
		return nil, err
	}
	// In one order, so the same question is the same statement (snapshotKey).
	principals := slices.SortedFunc(maps.Keys(modules), func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	// The committed envelope revision, read in this transaction, so the
	// consent is judged against the ceiling in force and never a registry a
	// newer envelope has replaced.
	var envelope uint64
	if t.consent != nil {
		var committed int64
		if err := t.q.QueryRow(t.ctx, `SELECT COALESCE(max(revision), 0) FROM public.module_envelopes`).Scan(&committed); err != nil {
			return nil, err
		}
		envelope = uint64(committed)
	}
	rows, err := t.q.Query(t.ctx, `
		SELECT i.id, i.org_id, i.registry_principal_id, i.status, i.revision + COALESCE(r.raised, 0), i.scope, COALESCE(r.owned, '{}'::jsonb), COALESCE(r.consent, '{}'::jsonb)
		  FROM public.installations i
		  LEFT JOIN public.authority_core_module_revisions r ON r.installation_id = i.id
		 WHERE i.kind = 'module' AND i.registry_principal_id = ANY($1)`+where+`
		 ORDER BY i.id`, append([]any{principals}, args...)...)
	if err != nil {
		return nil, err
	}
	type record struct {
		inst  domain.Installation
		scope []byte
	}
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (record, error) {
		var id, org, principal uuid.UUID
		var status string
		var revision int64
		var consented, ownedRaw, receiptRaw []byte
		if err := row.Scan(&id, &org, &principal, &status, &revision, &consented, &ownedRaw, &receiptRaw); err != nil {
			return record{}, err
		}
		// What the core attached to this installation, kept beside the record.
		owned := map[string][]string{}
		if err := json.Unmarshal(ownedRaw, &owned); err != nil {
			return record{}, fmt.Errorf("module installation %s owns an unreadable set: %w", id, err)
		}
		// The consent the core records on a module page's installation:
		// composition's receipt, which holds it at the reach the page had,
		// or an approved upgrade's (authority-core adoptLegacyReach, Install).
		var receipt domain.ConsentReceipt
		if err := json.Unmarshal(receiptRaw, &receipt); err != nil {
			return record{}, fmt.Errorf("module installation %s holds an unreadable consent: %w", id, err)
		}
		// The revision the core seals to and checks moves with everything the
		// consent's bindings are decided from: accounts' own revision (the
		// consent, its scope, an uninstall), the core's raise on a narrowing
		// redelivery, and the committed envelope revision, so an envelope
		// write ends every capability decided under the ceiling it replaced.
		// Its principal is the one the core gives every composition
		// installation (authority.StablePrincipalID of the organization and
		// the module): a module page's roles reach a module that checks owners
		// as the data this installation owns, as a solution's do (RBAC-1).
		return record{inst: domain.Installation{ID: id.String(), Organization: org.String(), Target: modules[principal],
			Status: moduleInstallationStatus(status), Revision: uint64(revision) + envelope, Owned: owned, Consent: receipt}, scope: consented}, nil
	})
	if err != nil {
		return nil, err
	}
	insts := make([]*domain.Installation, len(records))
	for i := range records {
		insts[i] = &records[i].inst
	}
	if err := t.withComposedPrincipals(insts); err != nil {
		return nil, err
	}
	out := make([]domain.Installation, 0, len(records))
	for _, r := range records {
		// What the administrator consented to, within the module envelope:
		// an installation whose consent allows no capability is not one the
		// core may issue through, and the bindings it allows bound every
		// issue through them (domain.Installation.Bindings).
		if t.consent != nil {
			bindings, active, err := t.consent(r.inst.Target, r.scope, envelope)
			if err != nil {
				return nil, err
			}
			if !active && r.inst.Status == domain.Active {
				r.inst.Status = domain.Pending
			}
			r.inst.Bindings = bindings
		}
		out = append(out, r.inst)
	}
	return out, nil
}

// moduleInstallationStatus is how the core reads accounts' lifecycle: only an
// active installation is one; consent awaiting its install step, or one that
// failed it, is pending.
func moduleInstallationStatus(status string) domain.Status {
	switch status {
	case "active":
		return domain.Active
	case "revoked":
		return domain.Revoked
	default:
		return domain.Pending
	}
}

func (t coreTx) Installation(id string) (domain.Installation, error) {
	inst, err := scanCoreInstallation(t.q.QueryRow(t.ctx, `SELECT `+coreInstallationColumns+` FROM public.authority_core_installations WHERE id = $1`, id))
	if !errors.Is(err, pgx.ErrNoRows) {
		return inst, err
	}
	if native, ok := asUUID(id); ok {
		found, err := t.moduleInstallations(` AND i.id = $2`, native)
		if err != nil {
			return domain.Installation{}, err
		}
		if len(found) == 1 {
			return found[0], nil
		}
	}
	return domain.Installation{}, coreMissing("installation", id)
}

func (t coreTx) InstallationByPrincipal(principal string) (domain.Installation, error) {
	if principal == "" {
		return domain.Installation{}, coreMissing("principal", principal)
	}
	inst, err := scanCoreInstallation(t.q.QueryRow(t.ctx, `SELECT `+coreInstallationColumns+` FROM public.authority_core_installations WHERE principal_id = $1`, principal))
	if !errors.Is(err, pgx.ErrNoRows) {
		return inst, err
	}
	// A module's installation record answers to the principal the core
	// gives it (moduleInstallations); it is derived, never stored, so it is
	// found by deriving it from each record's cheap columns, the live record
	// before a retired one, then read once in full.
	modules, err := t.hostModules()
	if err != nil || len(modules) == 0 {
		return domain.Installation{}, coreMissingOr(err, principal)
	}
	principals := slices.SortedFunc(maps.Keys(modules), func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	rows, err := t.q.Query(t.ctx, `
		SELECT i.id, i.org_id, i.registry_principal_id FROM public.installations i
		 WHERE i.kind = 'module' AND i.registry_principal_id = ANY($1)
		 ORDER BY (i.status = 'revoked'), i.revision DESC, i.id`, principals)
	if err != nil {
		return domain.Installation{}, err
	}
	type candidate struct{ id, org, registry uuid.UUID }
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		var c candidate
		return c, row.Scan(&c.id, &c.org, &c.registry)
	})
	if err != nil {
		return domain.Installation{}, err
	}
	for _, c := range candidates {
		if authority.StablePrincipalID(c.org.String(), modules[c.registry]) != principal {
			continue
		}
		found, err := t.moduleInstallations(` AND i.id = $2`, c.id)
		if err != nil {
			return domain.Installation{}, err
		}
		if len(found) == 1 && found[0].PrincipalID == principal {
			return found[0], nil
		}
		break
	}
	return domain.Installation{}, coreMissing("principal", principal)
}

// Installations are the solutions' installations the core decided and the
// module installations accounts holds now (a retired one is read by its id).
func (t coreTx) Installations(organization string) ([]domain.Installation, error) {
	// A module's row the core wrote before accounts held its modules' records
	// is not an installation any more; a module page's the core decided
	// through Review and Install (it carries a principal it stored) still is.
	const solutions = `SELECT ` + coreInstallationColumns + ` FROM public.authority_core_installations
		WHERE (principal_id <> '' OR target NOT IN (SELECT name FROM public.authority_core_modules WHERE kind <> 'solution'))`
	var rows pgx.Rows
	var modules []domain.Installation
	var err error
	if organization == "" {
		if modules, err = t.moduleInstallations(` AND i.status <> 'revoked'`); err == nil {
			rows, err = t.q.Query(t.ctx, solutions+` ORDER BY id`)
		}
	} else {
		org, ok := asUUID(organization)
		if !ok {
			return nil, nil
		}
		if modules, err = t.moduleInstallations(` AND i.status <> 'revoked' AND i.org_id = $2`, org); err == nil {
			rows, err = t.q.Query(t.ctx, solutions+` AND organization_id = $1 ORDER BY id`, org)
		}
	}
	if err != nil {
		return nil, err
	}
	decided, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Installation, error) { return scanCoreInstallation(row) })
	if err != nil {
		return nil, err
	}
	all := append(decided, modules...)
	sort.Slice(all, func(a, b int) bool { return all[a].ID < all[b].ID })
	return all, nil
}

func (t coreTx) PutInstallation(inst domain.Installation) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	if handled, err := t.raiseModuleInstallation(inst); handled || err != nil {
		return err
	}
	org, ok := asUUID(inst.Organization)
	if !ok {
		return fmt.Errorf("installation %s names organization %q, which is not one of this host's", inst.ID, inst.Organization)
	}
	consent, err := t.solutionConsentForWrite(inst)
	if err != nil {
		return err
	}
	owned := map[string][]string{}
	for kind, ids := range inst.Owned {
		if len(ids) > 0 {
			owned[kind] = ids
		}
	}
	ownedRaw, err := json.Marshal(owned)
	if err != nil {
		return err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_installations (id, organization_id, target, status, revision, agent_role, principal_id, installed_by, consent, owned)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (id) DO UPDATE SET organization_id = EXCLUDED.organization_id, target = EXCLUDED.target, status = EXCLUDED.status,
		       revision = EXCLUDED.revision, agent_role = EXCLUDED.agent_role, principal_id = EXCLUDED.principal_id,
		       installed_by = EXCLUDED.installed_by, consent = EXCLUDED.consent, owned = EXCLUDED.owned`,
		inst.ID, org, inst.Target, string(inst.Status), int64(inst.Revision), inst.AgentRole, inst.PrincipalID, inst.InstalledBy, consent, ownedRaw)
	return err
}

func coreMissingOr(err error, principal string) error {
	if err != nil {
		return err
	}
	return coreMissing("principal", principal)
}

// withComposedPrincipals gives each module record the principal the core gives
// a composition installation (authority.StablePrincipalID of the organization
// and the module) when no other identity holds it, exactly as the core's own
// composition does (principalFree): not a row the core decided, a module, a
// withdrawn module, an external client or a person. A taken principal leaves
// the record without one, owning nothing (RBAC-1).
func (t coreTx) withComposedPrincipals(insts []*domain.Installation) error {
	if len(insts) == 0 {
		return nil
	}
	derived := make([]string, len(insts))
	for i, inst := range insts {
		derived[i] = authority.StablePrincipalID(inst.Organization, inst.Target)
	}
	rows, err := t.q.Query(t.ctx, `
		SELECT principal_id FROM public.authority_core_installations WHERE principal_id = ANY($1)
		UNION SELECT principal FROM public.authority_core_modules WHERE principal = ANY($1)
		UNION SELECT principal FROM public.authority_core_tombstones WHERE principal = ANY($1)
		UNION SELECT id FROM public.authority_core_clients WHERE id = ANY($1)
		UNION SELECT uuid::text FROM public.users WHERE uuid::text = ANY($1)`, derived)
	if err != nil {
		return err
	}
	taken, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for i, inst := range insts {
		if !slices.Contains(taken, derived[i]) {
			inst.PrincipalID = derived[i]
		}
	}
	return nil
}

// raiseModuleInstallation applies the writes the core makes to a module's own
// installation record: raising its revision (a redelivery that narrows the
// module, a detachment, an upgrade), recording what it owns (an attachment to
// a module page's composition installation, RBAC-1), and recording the
// consent that holds a module page's installation at its approved reach
// (composition's receipt, or an approved upgrade's), all kept beside the
// record. It reports whether inst is such a record at all; any other change to one is
// refused, because the record is accounts' own. An installation the
// core decided (a solution's, or a module page's from before composition) has
// its own row, is written like a solution's and is never one of these.
func (t coreTx) raiseModuleInstallation(inst domain.Installation) (bool, error) {
	var decided bool
	if err := t.q.QueryRow(t.ctx, `SELECT EXISTS (SELECT 1 FROM public.authority_core_installations WHERE id = $1)`, inst.ID).Scan(&decided); err != nil || decided {
		return false, err
	}
	var kind string
	err := t.q.QueryRow(t.ctx, `SELECT kind FROM public.authority_core_modules WHERE name = $1`, inst.Target).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && kind == domain.KindSolution) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	current, err := t.Installation(inst.ID)
	if err != nil {
		return true, fmt.Errorf("module installation %s is not one accounts holds: %w", inst.ID, err)
	}
	owned := map[string][]string{}
	for kind, ids := range inst.Owned {
		if len(ids) > 0 {
			owned[kind] = ids
		}
	}
	changed := !maps.EqualFunc(owned, current.Owned, slices.Equal[[]string]) || inst.Consent != current.Consent
	if current.Organization != inst.Organization || current.Target != inst.Target || current.Status != inst.Status ||
		inst.AgentRole != "" || inst.PrincipalID != current.PrincipalID || inst.InstalledBy != "" || inst.Revision < current.Revision ||
		(inst.Revision == current.Revision && !changed) {
		return true, domain.Refuse("module installation %s is accounts' own record: the authority core only raises its revision and records what it owns and the consent that holds it; it makes no other change on it", inst.ID)
	}
	if len(owned) > 0 && inst.PrincipalID == "" {
		return true, domain.Refuse("module installation %s holds no principal, so it owns nothing", inst.ID)
	}
	ownedRaw, err := json.Marshal(owned)
	if err != nil {
		return true, err
	}
	receiptRaw, err := json.Marshal(inst.Consent)
	if err != nil {
		return true, err
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_module_revisions (installation_id, raised, owned, consent) VALUES ($1, $2, $3, $4)
		ON CONFLICT (installation_id) DO UPDATE SET raised = public.authority_core_module_revisions.raised + EXCLUDED.raised, owned = EXCLUDED.owned, consent = EXCLUDED.consent`,
		inst.ID, int64(inst.Revision-current.Revision), ownedRaw, receiptRaw)
	return true, err
}

func (t coreTx) RoleGrants(installationID string) ([]domain.RoleGrant, error) {
	rows, err := t.q.Query(t.ctx, `SELECT role, person_id, team_id FROM public.authority_core_role_grants WHERE installation_id = $1 ORDER BY role, person_id, team_id`, installationID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.RoleGrant, error) {
		g := domain.RoleGrant{InstallationID: installationID}
		return g, row.Scan(&g.Role, &g.PersonID, &g.TeamID)
	})
}

func (t coreTx) PutRoleGrant(g domain.RoleGrant) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	if err := t.syntheticGrantStands(g); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_role_grants (installation_id, role, person_id, team_id) VALUES ($1, $2, $3, $4)
		ON CONFLICT DO NOTHING`, g.InstallationID, g.Role, g.PersonID, g.TeamID)
	return err
}

func (t coreTx) DeleteRoleGrant(g domain.RoleGrant) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		DELETE FROM public.authority_core_role_grants WHERE installation_id = $1 AND role = $2 AND person_id = $3 AND team_id = $4`,
		g.InstallationID, g.Role, g.PersonID, g.TeamID)
	return err
}

func (t coreTx) DeleteRoleGrants(installationID string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `DELETE FROM public.authority_core_role_grants WHERE installation_id = $1`, installationID)
	return err
}

// --- revisions and epochs ---------------------------------------------------

// AuthorizationRevision is accounts' own organization revision: every RBAC
// change accounts records moves it, and so does every bump the core makes.
func (t coreTx) AuthorizationRevision(organization string) (uint64, error) {
	org, ok := asUUID(organization)
	if !ok {
		return 0, coreMissing("organization", organization)
	}
	var revision *int64
	err := t.q.QueryRow(t.ctx, `
		SELECT r.revision FROM public.organizations o
		  LEFT JOIN public.organization_authorization_revisions r ON r.org_id = o.id
		 WHERE o.id = $1`, org).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, coreMissing("organization", organization)
	}
	if err != nil {
		return 0, err
	}
	if revision == nil || *revision <= 0 {
		return 0, fmt.Errorf("organization %s has no authorization revision", organization)
	}
	return uint64(*revision), nil
}

func (t coreTx) BumpAuthorizationRevision(organization string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	org, ok := asUUID(organization)
	if !ok {
		return coreMissing("organization", organization)
	}
	_, err := t.q.Exec(t.ctx, `SELECT public.bump_organization_authorization_revision($1)`, org)
	return err
}

// PersonEpoch moves when the core is told a person changed, and whenever
// accounts moves the person's own authorization revision in any of their
// organizations: the sum only grows, because each term only grows.
func (t coreTx) PersonEpoch(person string) (uint64, error) {
	var epoch int64
	user, isUser := asUUID(person)
	var principal *uuid.UUID
	if isUser {
		principal = &user
	}
	err := t.q.QueryRow(t.ctx, `
		SELECT COALESCE((SELECT epoch FROM public.authority_core_person_epochs WHERE person_id = $1), 0)
		     + COALESCE((SELECT sum(revision) FROM public.principal_authorization_revisions WHERE $2::uuid IS NOT NULL AND principal_id = $2), 0)
		     + 1`, person, principal).Scan(&epoch)
	return uint64(epoch), err
}

func (t coreTx) BumpPersonEpoch(person string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_person_epochs (person_id, epoch) VALUES ($1, 1)
		ON CONFLICT (person_id) DO UPDATE SET epoch = public.authority_core_person_epochs.epoch + 1`, person)
	return err
}

func (t coreTx) GrantEpoch(person, installationID string) (uint64, error) {
	var epoch int64
	err := t.q.QueryRow(t.ctx, `SELECT COALESCE((SELECT epoch FROM public.authority_core_grant_epochs WHERE person_id = $1 AND installation_id = $2), 0)`,
		person, installationID).Scan(&epoch)
	return uint64(epoch), err
}

func (t coreTx) BumpGrantEpoch(person, installationID string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_grant_epochs (person_id, installation_id, epoch) VALUES ($1, $2, 1)
		ON CONFLICT (person_id, installation_id) DO UPDATE SET epoch = public.authority_core_grant_epochs.epoch + 1`, person, installationID)
	return err
}

func (t coreTx) OwnerAwareRevision(audience string) (uint64, error) {
	var revision int64
	err := t.q.QueryRow(t.ctx, `SELECT COALESCE((SELECT revision FROM public.authority_core_owner_aware WHERE audience = $1), 0)`, audience).Scan(&revision)
	return uint64(revision), err
}

func (t coreTx) BumpOwnerAwareRevision(audience string) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_owner_aware (audience, revision) VALUES ($1, 1)
		ON CONFLICT (audience) DO UPDATE SET revision = public.authority_core_owner_aware.revision + 1`, audience)
	return err
}

// --- delegations ------------------------------------------------------------

const coreDelegationColumns = `id, organization_id::text, grantor, module, purpose, scopes, revoked, expires_at, client_id, audience, resource`

func scanCoreDelegation(row pgx.Row) (domain.Delegation, error) {
	var d domain.Delegation
	var expires *time.Time
	var raw []byte
	if err := row.Scan(&d.ID, &d.Organization, &d.Grantor, &d.Module, &d.Purpose, &raw, &d.Revoked, &expires, &d.ClientID, &d.Audience, &d.Resource); err != nil {
		return d, err
	}
	var scopes []storedScope
	if err := json.Unmarshal(raw, &scopes); err != nil {
		return d, fmt.Errorf("delegation %s: stored scopes do not read: %w", d.ID, err)
	}
	d.Scopes = loadScopes(scopes)
	if expires != nil {
		d.ExpiresAt = expires.UTC()
	}
	return d, nil
}

func (t coreTx) Delegation(id string) (domain.Delegation, error) {
	d, err := scanCoreDelegation(t.q.QueryRow(t.ctx, `SELECT `+coreDelegationColumns+` FROM public.authority_core_delegations WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Delegation{}, coreMissing("delegation", id)
	}
	return d, err
}

func (t coreTx) Delegations() ([]domain.Delegation, error) {
	rows, err := t.q.Query(t.ctx, `SELECT `+coreDelegationColumns+` FROM public.authority_core_delegations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Delegation, error) { return scanCoreDelegation(row) })
	sort.Slice(out, func(a, b int) bool { return out[a].ID < out[b].ID })
	return out, err
}

func (t coreTx) PutDelegation(d domain.Delegation) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	org, ok := asUUID(d.Organization)
	if !ok {
		return fmt.Errorf("delegation %s names organization %q, which is not one of this host's", d.ID, d.Organization)
	}
	raw, err := json.Marshal(storeScopes(d.Scopes))
	if err != nil {
		return err
	}
	var expires *time.Time
	if !d.ExpiresAt.IsZero() {
		until := d.ExpiresAt.UTC()
		expires = &until
	}
	_, err = t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_delegations (id, organization_id, grantor, module, purpose, scopes, revoked, expires_at, client_id, audience, resource)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (id) DO UPDATE SET organization_id = EXCLUDED.organization_id, grantor = EXCLUDED.grantor, module = EXCLUDED.module,
		       purpose = EXCLUDED.purpose, scopes = EXCLUDED.scopes, revoked = EXCLUDED.revoked, expires_at = EXCLUDED.expires_at,
		       client_id = EXCLUDED.client_id, audience = EXCLUDED.audience, resource = EXCLUDED.resource`,
		d.ID, org, d.Grantor, d.Module, d.Purpose, raw, d.Revoked, expires, d.ClientID, d.Audience, d.Resource)
	return err
}

// --- single-use nonces ------------------------------------------------------

// AuthorityCoreReplay is core's replay store for the capabilities the core
// issues: one row per consumed nonce, shared by every replica.
func (s *PostgresStore) AuthorityCoreReplay() workcontext.ReplayStore {
	return AuthorityCoreReplay{s: s}
}

// AuthorityCoreReplay consumes a nonce once across every replica, judged by
// the database's clock; an expired consumption is reclaimed by the next one.
type AuthorityCoreReplay struct{ s *PostgresStore }

// Consume records nonce as spent until retainUntil, refusing it the second time.
// The consumption is a transaction of its own that commits before Consume
// returns, whatever the transaction its caller holds does: a nonce spent inside
// a caller's transaction that rolled back would be unspent, and its capability
// replayable.
func (r AuthorityCoreReplay) Consume(ctx context.Context, nonce string, retainUntil time.Time) error {
	recordControlPlane(ctx)
	return r.s.withIndependentControlPlaneWrite(ctx, func(ctx context.Context) error {
		q := r.s.getQueryExecutor(ctx)
		if _, err := q.Exec(ctx, `DELETE FROM public.authority_core_replay WHERE nonce = $1 AND retain_until <= now()`, nonce); err != nil {
			return err
		}
		tag, err := q.Exec(ctx, `INSERT INTO public.authority_core_replay (nonce, retain_until) VALUES ($1, $2) ON CONFLICT (nonce) DO NOTHING`, nonce, retainUntil)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: nonce %s", workcontext.ErrReplayed, nonce)
		}
		return nil
	})
}

// PurgeExpiredAuthorityReplays deletes the consumptions whose capability has expired.
func (r AuthorityCoreReplay) PurgeExpiredAuthorityReplays(ctx context.Context) (int64, error) {
	var purged int64
	err := r.s.WithControlPlane(ctx, func(ctx context.Context) error {
		tag, err := r.s.getQueryExecutor(ctx).Exec(ctx, `DELETE FROM public.authority_core_replay WHERE retain_until <= now()`)
		purged = tag.RowsAffected()
		return err
	})
	return purged, err
}

// RoleView is the role view a session was opened with, ErrNotFound when it has
// none. Its team is what makes it a cast: read and written with the rest. The record is written once (the table grants no update or delete).
func (t coreTx) RoleView(session string) (domain.RoleView, error) {
	v := domain.RoleView{SessionID: session}
	var roles []byte
	err := t.q.QueryRow(t.ctx, `SELECT parent_session_id, person_id, organization_id, roles, team_id
		FROM public.authority_core_role_views WHERE session_id=$1`, session).
		Scan(&v.Parent, &v.Person, &v.Organization, &roles, &v.Team)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, coreMissing("role view of session", session)
	}
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(roles, &v.Roles); err != nil {
		return domain.RoleView{}, fmt.Errorf("role view of session %s: stored roles do not read: %w", session, err)
	}
	return v, nil
}

func (t coreTx) PutRoleView(v domain.RoleView) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	roles, err := json.Marshal(v.Roles)
	if err != nil {
		return err
	}
	_, err = t.q.Exec(t.ctx, `INSERT INTO public.authority_core_role_views
		(session_id, parent_session_id, person_id, organization_id, roles, team_id) VALUES ($1,$2,$3,$4,$5,$6)`,
		v.SessionID, v.Parent, v.Person, v.Organization, roles, v.Team)
	return err
}
