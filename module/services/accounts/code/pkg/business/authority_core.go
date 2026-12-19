package business

// The host interfaces are decided by the shared authority core
// (codefly-dev/authority libraries/authority-core), the same one the local
// authority runs. This file builds it over this host's store and signing key;
// accounts keeps what is its own: identity, the signing key, delivery, the
// review of workload credentials, and the audit journal.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/wool"
	"github.com/codefly-dev/core/workcontext"

	"accounts/pkg/permissioncatalog"
)

// AuthorityCoreStore is a store that keeps the authority core's records.
type AuthorityCoreStore interface {
	AuthorityCoreWithConsent(ModuleConsent) authority.Store
	AuthorityCoreReplay() workcontext.ReplayStore
}

// ModuleConsent answers, for one module installation's recorded consent (its
// installations.scope) and the envelope revision committed in the reading
// transaction, whether the installation allows any capability and what it
// allows of the module's operation bindings. The authority core bounds every
// issue through a binding by it (domain.Installation.Bindings).
type ModuleConsent func(prefix string, consent []byte, committedEnvelope uint64) (bindings map[string]domain.Binding, active bool, err error)

// ErrAuthorityCoreUnconfigured reports a host interface call this host cannot
// decide: the authority core is not built (no signing key, or a store that
// keeps no core records).
var ErrAuthorityCoreUnconfigured = errors.New("the authority core is not configured")

type authorityCoreState struct {
	mu   sync.RWMutex
	core *authority.Service
	err  error
	// access is the access core over core and its store, nil when the store
	// keeps no access grants (AccessService).
	access *access.Service
	// bootPending: the core is built and its boot reconciliation waits for
	// the reconcile pass that derives the module registry it reads
	// (completeAuthorityCoreBoot).
	bootPending bool
	// step overrides the host's durable setup adapter for explicit test/host
	// integration. An absent override uses canonicalInstallationStep.
	step authority.InstallStep
	// observer is told each decision the core tells this host, before the
	// journal (SetAuthorityDecisionObserver); nil tells nobody.
	observer atomic.Pointer[func(authority.Decision)]
	// enforcement is what this host states of enforcement profiles and
	// declared freshness (SetAuthorityEnforcement), read when the core is
	// built.
	enforcement AuthorityEnforcement
	// unpermitted names the modules held in-process that this host does not
	// list, as last read (noteUnpermittedInProcess): the core refuses them.
	unpermitted []string
	// installedReads verifies a context of the installed content-read class
	// for the access core (SetInstalledContentReadVerifier); nil, the
	// authority core is asked, which refuses one.
	installedReads atomic.Pointer[InstalledContentReadVerifier]
	// keys is this process's view of the Work Context key ring, nil until a
	// start opened it (OpenWorkContextKeyring); keyCustody is how the host
	// keeps the ring's keys (SetWorkContextKeyCustody).
	keys       *workContextKeyring
	keyCustody WorkContextKeyCustody
}

func (s *Service) authorityCoreState() *authorityCoreState {
	if s.authorityCore == nil {
		s.authorityCore = &authorityCoreState{err: ErrAuthorityCoreUnconfigured}
	}
	return s.authorityCore
}

// ConfigureAuthorityCore builds the core over this host's store, signing as
// issuer with the Work Context key ring's current key, so every verifier
// pinning Keys verifies what the core issues. key, under keyID, is the key the
// key service delivered at this start: the ring is opened with it
// (OpenWorkContextKeyring), and it signs unless a rotation has moved the ring
// to a later version. A module is installed at an organization
// only by accounts' own consent (an administrator's install, within the module
// envelope): the core installs none itself and reads accounts' records live
// (HostInstallsModules), so an uninstall or a narrowed ceiling ends it there at
// once. Then the core's boot reconciliation runs (reconcileAuthorityCoreBoot).
//
// That reconciliation reads every module installation's consent through the
// module registry (moduleConsent), which a reconcile pass derives and which a
// host starts without. Run before that pass, it is refused for every consent
// ("the registry was derived from envelope revision 0"), so on a host whose
// pass derives the registry it always waits for a pass: the pass runs it once
// the registry is derived and every later pass retries it until it completes
// (completeAuthorityCoreBoot). It never asks whether a pass has derived the
// registry already: the host holds a registry before any pass has run (the
// empty one boot wiring stores, SetModuleCapabilities), and the first pass
// races this call, so the answer would be a guess. The pass it asks for
// below runs it either way. An error with the core built (AuthorityCore
// answers it) is a reconciliation that did not complete; it never stops the
// host.
func (s *Service) ConfigureAuthorityCore(ctx context.Context, issuer, keyID string, key ed25519.PrivateKey) error {
	state := s.authorityCoreState()
	core, err := s.newAuthorityCore(ctx, issuer, keyID, key)
	var grants *access.Service
	if err == nil {
		// A store that keeps no access grants serves no access interface;
		// the authority core is built all the same.
		if grants, err = s.newAccessService(core); errors.Is(err, ErrAccessUnconfigured) {
			grants, err = nil, nil
		}
	}
	waits := err == nil && s.registryPassTrigger != nil
	state.mu.Lock()
	state.core, state.err, state.bootPending, state.access = core, err, waits, grants
	state.mu.Unlock()
	if err != nil {
		return err
	}
	// A module the store holds in-process that this host no longer lists is
	// refused by the core from its first call, and named here.
	if err := s.noteUnpermittedInProcess(ctx, core); err != nil {
		wool.Get(ctx).In("ConfigureAuthorityCore").Error("the modules held in-process that this host does not list could not be read, so none is named until a delivery pass reads them; the core refuses them all the same", wool.ErrField(err))
	}
	// A promotion another process took while the core was being built.
	if err := s.FollowWorkContextKeyring(ctx); err != nil {
		return err
	}
	// A delivery that arrived before the core was built is pending on it
	// (applyCoreModule): a pass now applies it, rather than the next interval.
	// On a host whose pass derives the registry, that pass also runs the boot
	// reconciliation, which a pass already in flight may have passed by
	// before bootPending was set.
	s.requestRegistryPass()
	if waits {
		return nil
	}
	return errors.Join(s.reconcileAuthorityCoreBoot(ctx, core), s.KeepAuthorityCoreCurrent(ctx))
}

// reconcileAuthorityCoreBoot is what the core reconciles once per start. A
// consent recorded before its reach was kept adopts, once, what its approved
// roles reach as the composition stands (installation.reach_adopted); until
// then the core holds it to that same reach, and every delivery adopts before
// it changes the composition. Then every applied delivery is composed in the
// core, so a module delivered before this host decided through the core, or
// while its core could not be built, is composed there too.
func (s *Service) reconcileAuthorityCoreBoot(ctx context.Context, core *authority.Service) error {
	var failures []error
	if err := core.AdoptLegacyReach(ctx); err != nil {
		failures = append(failures, fmt.Errorf("authority core: adopt the reach of earlier consents: %w", err))
	}
	if err := s.ReconcileHeldDeliveries(ctx); err != nil {
		failures = append(failures, fmt.Errorf("authority core: compose the applied deliveries: %w", err))
	}
	return errors.Join(failures...)
}

// completeAuthorityCoreBoot runs the core's boot reconciliation a pass waits
// for, once the pass has derived the module registry; until it completes,
// every pass retries it.
func (s *Service) completeAuthorityCoreBoot(ctx context.Context) error {
	state := s.authorityCoreState()
	state.mu.RLock()
	core, pending := state.core, state.bootPending
	state.mu.RUnlock()
	if core == nil || !pending {
		return nil
	}
	if err := s.reconcileAuthorityCoreBoot(ctx, core); err != nil {
		return err
	}
	state.mu.Lock()
	state.bootPending = false
	state.mu.Unlock()
	return nil
}

// AuthorityCoreBootPending is whether the core's boot reconciliation still
// waits for a reconcile pass to run it (completeAuthorityCoreBoot).
func (s *Service) AuthorityCoreBootPending() bool {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.bootPending
}

// KeepAuthorityCoreCurrent is what boot and every delivery pass run once the
// applied deliveries are composed: every declaration a live consent approved
// that the store does not keep yet is written where it can be rebuilt and is
// what was consented to (keepApprovedDeclarations), every composed module
// is installed in every organization that does not hold it yet
// (InstallComposedModules), and, when this pass installed one, every module
// page's installation the host just made takes composition's receipt
// (AdoptLegacyReach), so it is held at the reach the page has now, as the
// core's own composition holds one, and a later delivery that widens a role
// offers an upgrade instead of giving the wider reach to the grants made
// under this one. A pass that installed nothing holds nothing new: what boot
// left unadopted (reconcileAuthorityCoreBoot) is journalled once per start
// there, and adopted silently by the core before every delivery, never
// journalled again by every pass. All three are idempotent.
func (s *Service) KeepAuthorityCoreCurrent(ctx context.Context) error {
	var failures []error
	if err := s.keepApprovedDeclarations(ctx); err != nil {
		failures = append(failures, fmt.Errorf("authority core: keep the approved declarations: %w", err))
	}
	installed, err := s.InstallComposedModules(ctx)
	if err != nil {
		failures = append(failures, err)
	}
	if core, err := s.AuthorityCore(); err == nil && installed > 0 {
		if err := core.AdoptLegacyReach(ctx); err != nil {
			failures = append(failures, fmt.Errorf("authority core: hold the composed module pages at their reach: %w", err))
		}
	}
	if core, err := s.AuthorityCore(); err == nil {
		if err := s.noteUnpermittedInProcess(ctx, core); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// WorkContextMaxTTL is the longest any Work Context this host issues lives,
// the authority core's own ceiling (authority.DefaultMaxTTL), not the Work
// Context library's default of an hour. Removing a grant moves a revision and
// ends what was issued under it at the next check; the lifetime is what bounds
// the cases no revision reaches (a grant that expires, a token that leaks).
// The gateway hop renews a held context before it lapses, so a person sees no
// difference; a task that outlives it asks again.
const WorkContextMaxTTL = authority.DefaultMaxTTL

func (s *Service) newAuthorityCore(ctx context.Context, issuer, keyID string, key ed25519.PrivateKey) (*authority.Service, error) {
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return nil, fmt.Errorf("%w: the store keeps no authority core records", ErrAuthorityCoreUnconfigured)
	}
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(keyID) == "" || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: an issuer, a key id and an Ed25519 signing key are required", ErrAuthorityCoreUnconfigured)
	}
	// The ring: the core signs with its current key and verifies with the
	// keys it publishes, read live at every verification.
	// A start that opened it already, with this key, keeps that ring.
	ring := s.workContextKeyring()
	if ring == nil || ring.delivered.id != keyID || !ring.delivered.key.Equal(key) {
		if err := s.OpenWorkContextKeyring(ctx, keyID, key); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAuthorityCoreUnconfigured, err)
		}
		ring = s.workContextKeyring()
	}
	signing := ring.signing.Load()
	ring.coreSigns.Store(&signing.id)
	coreStore := store.AuthorityCoreWithConsent(s.moduleConsent)
	enforcement := s.AuthorityEnforcement()
	cfg := authority.Config{
		Issuer: issuer, KeyID: signing.id, Signer: signing.key, VerificationKeys: ring,
		Replay: store.AuthorityCoreReplay(), MaxTTL: WorkContextMaxTTL, Journal: s.journalAuthorityAndAccess(store),
		Decisions:           s.tellAuthorityDecision,
		CheckSession:        s.CheckCapabilitySession,
		HostInstallsModules: true,
		// The kill switches are served: the store keeps suspensions in the
		// core's own transaction (migration 82) and journalAuthority records
		// each one placed or lifted in it.
		Suspensions: true,
		// A deployed host, never the local profile: agent bounds are enforced,
		// and the core refuses to observe them instead (ObserveAgentBounds).
		LocalProfile: false,
		// What this host states of enforcement (SetAuthorityEnforcement):
		// the modules it permits the in-process profile, its ceiling on a
		// declared freshness, and whether a delivery must name a profile.
		// The list is also the one thing this host states of which composed
		// modules it serves: the core refuses a module held under the
		// profile that the list no longer names, and everything it obtained,
		// at every entry point (the core's unserved-module rule). This host
		// has no other reason not to serve a module, so it states none
		// (authority.Config.Unserved) and applies no rule of its own.
		PermitsInProcess:   s.permitsInProcess,
		MaxFreshness:       enforcement.MaxFreshness,
		RequireEnforcement: enforcement.RequireProfile,
	}
	// Work nobody is present for: the synthetic identities this host's
	// operator configured and what each agent's tools declare, read live from
	// the store the core decides over (migration 85). A store that keeps
	// neither configures none: every synthetic issue is refused and no agent
	// is bounded by its tools.
	if records, keeps := coreStore.(UnattendedStore); keeps {
		source := unattendedSource{store: records}
		cfg.SyntheticIdentities, cfg.AgentTools = source, source
	}
	core, err := authority.New(coreStore, cfg)
	if err != nil {
		return nil, err
	}
	if _, err := core.ApplyModule(ctx, sourceOperationPolicy()); err != nil {
		return nil, fmt.Errorf("register host datasource policy: %w", err)
	}
	return core, nil
}

// journalAuthorityAndAccess is the core's journal: this host's audit record
// and, over a store whose authority transaction carries the access grants,
// the ending of an uninstalled installation's grants in the transaction that
// uninstalls it, recorded there through the access journal
// (access.EndInstallationGrants), so a reinstall, which keeps the
// installation's id and principal, revives none.
func (s *Service) journalAuthorityAndAccess(store AuthorityCoreStore) func(context.Context, authority.Tx, domain.Event) error {
	if _, keeps := store.AuthorityCoreWithConsent(s.moduleConsent).(access.Store); keeps {
		return func(ctx context.Context, tx authority.Tx, e domain.Event) error {
			if e.Kind == domain.InstallationUninstalled {
				grants, ok := tx.(access.Tx)
				if !ok {
					return errors.New("the authority transaction carries no access grants, so an uninstall cannot forget them")
				}
				if _, err := access.EndInstallationGrants(ctx, grants, s.journalAccess, e.Organization, e.Subject, e.Actor); err != nil {
					return err
				}
			}
			return s.journalAuthority(ctx, tx, e)
		}
	}
	return s.journalAuthority
}

// AuthoritySnapshotStore answers every authority-core read of one question
// from one transaction (infra.PostgresStore.WithAuthoritySnapshot).
type AuthoritySnapshotStore interface {
	WithAuthoritySnapshot(ctx context.Context, fn func(context.Context) error) error
}

// WithAuthoritySnapshot runs one authority question, fn, with the core's reads
// answered from one transaction of the store, when the store keeps one, and
// read source by source otherwise. It is the question's own read, never a cache
// across questions: see the store's method.
func (s *Service) WithAuthoritySnapshot(ctx context.Context, fn func(context.Context) error) error {
	if store, ok := s.store.(AuthoritySnapshotStore); ok {
		return store.WithAuthoritySnapshot(ctx, fn)
	}
	return fn(ctx)
}

// AuthorityCore is the core every host interface operation is decided by.
func (s *Service) AuthorityCore() (*authority.Service, error) {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.core == nil {
		return nil, state.err
	}
	return state.core, nil
}

// ComposedAudience is the module the core composed under audience, the
// principal every capability to it names, read as the core reads an audience
// (IssueForPerson reads its module by principal, not by its delivery's name).
// A module the core does not compose is domain.ErrNotFound; a host that
// builds no core answers ErrAuthorityCoreUnconfigured.
func (s *Service) ComposedAudience(ctx context.Context, audience string) (domain.Module, error) {
	if _, err := s.AuthorityCore(); err != nil {
		return domain.Module{}, err
	}
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return domain.Module{}, ErrAuthorityCoreUnconfigured
	}
	var m domain.Module
	err := store.AuthorityCoreWithConsent(s.moduleConsent).Read(ctx, func(tx authority.Tx) (err error) {
		m, err = tx.Module(audience)
		return err
	})
	return m, err
}

// ServesModule reports whether this host serves a module under prefix: one
// its registry carries, or one it declares (a declared module's alias, as the
// host's audience vocabulary admits it, HostAudiences), which the registry
// omits while its envelope does not name it or while it is fenced. It is an
// existence guard, not a capability decision: it reads the registry through
// ModulePrincipals, the accessor for callers that inspect the declaration.
func (s *Service) ServesModule(ctx context.Context, prefix string) (bool, error) {
	if _, served := s.ModulePrincipals()[ModulePrincipalID(prefix)]; served {
		return true, nil
	}
	bindings, err := s.liveDeclaredBindings(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(bindings, func(b LiveDeclaredBinding) bool {
		return b.Kind == SolutionDeclaredKindModule && strings.TrimSpace(b.Alias) == prefix
	}), nil
}

// SetAuthorityInstallStep sets the step a solution installation runs before
// it is active; nil restores the host's durable setup adapter.
func (s *Service) SetAuthorityInstallStep(step authority.InstallStep) {
	state := s.authorityCoreState()
	state.mu.Lock()
	state.step = step
	state.mu.Unlock()
}

// AuthorityInstallStep is the step a solution installation runs.
func (s *Service) AuthorityInstallStep() authority.InstallStep {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.step != nil {
		return state.step
	}
	return s.canonicalInstallationStep
}

// MemberPermissions are the contributed permissions every current member of
// an organization holds as a person (a contribution's `members: true`),
// sorted by resource and action.
func MemberPermissions() []permissioncatalog.Permission {
	var out []permissioncatalog.Permission
	for _, p := range permissioncatalog.Permissions() {
		if p.Members {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b permissioncatalog.Permission) int {
		return strings.Compare(a.Resource+":"+a.Action, b.Resource+":"+b.Action)
	})
	return out
}
