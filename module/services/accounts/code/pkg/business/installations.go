package business

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/wool"
)

// InstallSolutionParams is the composed install request. The agent principal,
// solution scope node, standing grant, and installation row are created together
// in one transaction; see InstallationStore.InstallSolution.
type InstallSolutionParams struct {
	ApprovalReplayed    bool `json:"-"`
	Approval            *InstallationApproval
	Kind                string
	RegistryBindingID   string
	RegistryPrincipalID string
	Scope               *InstallationScope
	// ModuleCeiling is resolved by prepareInstallation, never from the request.
	// Re-consent may approve this current ceiling; partial reductions use the
	// NarrowInstallation lifecycle instead.
	ModuleCeiling    *InstallationScope
	EnvelopeRevision uint64
	// InstallerPrincipalID records ownership for bounded nonhuman reconciliation.
	InstallerPrincipalID string
	OrgID                string
	AgentIdentifier      string // "publisher/name:version"
	// TargetID is the immutable solution target being installed — one continuous
	// period of one binding's presence (solution_targets.go). An installer names
	// an identity, never a route alias: an alias is reusable, so installing by
	// alias installs whatever holds it now and whatever takes it later.
	TargetID string
	// RouteAlias is the alias the target currently serves, resolved from the
	// target by the service before the transaction. DISPLAY ONLY — it is the
	// default label of the authority-root scope node and appears in the audit
	// payload. Nothing joins on it and nothing is authorised by it.
	RouteAlias  string
	DisplayName string // empty defaults to AgentIdentifier
	// RootScopeLabel is the display label of the kind='solution' node. The node's
	// ltree path is derived server-side from its id (ADR-0002), never caller-chosen.
	RootScopeLabel string
	RoleID         string // the least-privilege role granted at the root node
	// NoStandingAuthority is resolved from the paired module declaration. It is
	// never a public input; the store rechecks it against locked delivery rows.
	NoStandingAuthority bool `json:"-"`
	// ByComposition marks the host's own composition install of a module
	// (installByComposition): no person acts, so no administrator approves it
	// and it is recorded as the system's, the owner of record still a current
	// administrator. It is never a public input.
	ByComposition bool `json:"-"`
	// OwnerPrincipalID is the accountable human of record; empty defaults to the
	// installing admin (GrantedBy). Must be a current org admin.
	OwnerPrincipalID    string
	CoOwnerPrincipalIDs []string
	// AllowedAudiences / AllowedScopes is the agent's ceiling (migration 108).
	AllowedAudiences []string
	AllowedScopes    []string
	// GrantedBy is the installing admin — the standing grant's grantor and the
	// default owner of record.
	GrantedBy string
	// ConsumesNamespaces is the set of event namespaces the installed solution
	// declares it consumes from (its manifest `consumes`). At install these are
	// materialized into durable subscriptions for the fresh agent principal from
	// the composed catalog — the compose/install half of the Subscribe grant
	// (EVENTS.md §Subscriptions). Empty means the solution consumes nothing, so
	// no subscription is materialized.
	ConsumesNamespaces []string
}

// InstallationStore is the narrow persistence surface the installation Service
// calls into, mirroring the PrincipalStore pattern so business depends on an
// interface rather than the full PostgresStore. Every method runs inside the
// caller's WithOrgTx transaction (except the headless mint resolution, which is
// on WorkContextAuthorityStore).
type InstallationStore interface {
	InstallSolution(ctx context.Context, params *InstallSolutionParams) (*gen.Installation, error)
	GetInstallation(ctx context.Context, orgID, installationID string) (*gen.Installation, gen.InstallationHealth, error)
	TransferInstallationOwnership(ctx context.Context, orgID, installationID, newOwnerPrincipalID string, coOwnerPrincipalIDs []string) (*gen.Installation, error)
	// The bool reports whether this call actually flipped a nonrevoked installation
	// to revoked, so the caller emits the audit event exactly once.
	UninstallSolution(ctx context.Context, orgID, installationID string) (*gen.Installation, bool, error)
	// ListInstallations returns one page of an org's installations with their live
	// health, ordered on the keyset the cursor advances. limit is the page size the
	// caller wants PLUS one: the extra row is how the caller detects a further page
	// without a second count query, exactly as ListAccessibleScopes does.
	ListInstallations(ctx context.Context, orgID string, status gen.InstallationStatus, pageToken string, limit int) ([]*gen.InstallationSummary, error)
	// ListCatalogueInstallations reads every organization's active
	// installations for the platform Catalogue (platform_catalogue.go). Unlike
	// the methods above it runs under the control plane, not an org transaction.
	ListCatalogueInstallations(ctx context.Context) ([]*CatalogueInstallationRecord, error)
	// InstallationRootScopePath resolves one of orgID's ACTIVE installations to
	// the scope path of its authority-root node; not found otherwise.
	InstallationRootScopePath(ctx context.Context, orgID, installationID string) (string, error)
	// ListInstallationExposure returns, per active installation of orgID among
	// installationIDs, its root scope path and the team grants reaching it.
	ListInstallationExposure(ctx context.Context, orgID string, installationIDs []string) (map[string]*InstallationExposure, error)
	// RolePermits reports whether a role visible to the tenant permits
	// (resource, action), directly or by wildcard.
	RolePermits(ctx context.Context, roleID, resource, action string) (bool, error)
	// RolePermittedScopes answers RolePermits for a whole (resource, action) set
	// in one statement, in the order asked, through the same match. It is what a
	// derived role's permission set is built from (derived_module_access.go).
	RolePermittedScopes(ctx context.Context, roleID string, resources, actions []string) ([]bool, error)
	// EnsureDerivedRole writes the role this host derived for one (solution
	// installation, reached module, chosen role) and returns its id, replacing
	// its permission set so a moved declaration is reconciled rather than
	// accumulated.
	EnsureDerivedRole(ctx context.Context, role DerivedRole) (string, error)
	// DerivedScopeGrants lists the grants caused by one grant, or by every grant
	// at one installation's authority-root node, so a revocation removes exactly
	// what it caused.
	DerivedScopeGrants(ctx context.Context, orgID, causeGrantID, causeScopeNodeID string) ([]*gen.ScopeGrant, error)
	// WithOrgReadSnapshot runs fn on one read-only REPEATABLE READ snapshot
	// bound to orgID, so several reads describe one moment.
	WithOrgReadSnapshot(ctx context.Context, orgID string, fn func(ctx context.Context) error) error
}

func (s *Service) installationStore() InstallationStore {
	if is, ok := s.store.(InstallationStore); ok {
		return is
	}
	panic("Service.store does not implement InstallationStore; see postgres_installations.go")
}

// InstallSolution composes an installation in one transaction and emits
// installation.created with the grantor, the granted role, and the agent
// principal. The owner of record defaults to the installing admin.
func (s *Service) InstallSolution(ctx context.Context, actorID string, params *InstallSolutionParams) (*gen.Installation, error) {
	w := wool.Get(ctx).In("InstallSolution",
		wool.Field("org_id", params.OrgID),
		wool.Field("target_id", params.TargetID))
	// Bind the original intent before prepareInstallation fills mutable defaults.
	approval, approvalErr := params.Approval.bindIntent(struct {
		Actor  string
		Params *InstallSolutionParams
	}{actorID, params})
	if approvalErr != nil {
		return nil, approvalErr
	}
	params.Approval = approval
	if err := s.checkInstallable(ctx, actorID, params); err != nil {
		return nil, err
	}
	actorType := s.actorTypeForCreator(ctx, actorID)
	var by map[string]any
	if params.ByComposition {
		actorID, actorType, by = "", ActorTypeSystem, map[string]any{"by": "composition"}
	}
	var installation *gen.Installation
	if err := s.store.WithOrgTx(ctx, params.OrgID, func(ctx context.Context) error {
		var e error
		installation, e = s.installationStore().InstallSolution(ctx, params)
		if e != nil {
			return e
		}
		if params.ApprovalReplayed {
			return nil
		}
		// Publish installation.created in the same transaction (outbox). The
		// boundary is the solution scope node the install just composed.
		if e := s.publishLifecycleEvent(ctx, EventInstallationCreated, params.OrgID,
			installation.GetRootScopeNodeId(), actorID, map[string]any{
				"installation_id":    installation.GetId(),
				"agent_principal_id": installation.GetAgentPrincipalId(),
				"target_id":          params.TargetID,
			}); e != nil {
			return e
		}
		payload := map[string]any{
			"agent_principal_id": installation.AgentPrincipalId,
			"target_id":          params.TargetID,
			"role_id":            params.RoleID,
			"allowed_audiences":  params.AllowedAudiences,
			"allowed_scopes":     params.AllowedScopes,
		}
		for key, value := range by {
			payload[key] = value
		}
		return s.emitTx(ctx, actorID, actorType, EventInstallationCreated,
			"installation", installation.Id, params.OrgID, payload)
	}); err != nil {
		return nil, w.Wrapf(err, "cannot install solution")
	}
	// Materialize the installed solution's declared consumes into durable
	// subscriptions for its fresh agent principal (EVENTS.md §Subscriptions). This
	// is a control-plane write, so it runs after the tenant install transaction
	// commits rather than inside it; it is idempotent, so a failure here is
	// recovered by a reinstall or a runtime Subscribe and never corrupts the
	// install. A solution that consumes nothing materializes nothing.
	if err := s.MaterializeSubscriptionsFromCatalog(ctx, installation.GetAgentPrincipalId(), actorID, params.ConsumesNamespaces); err != nil {
		w.Warn("cannot materialize installed solution subscriptions", wool.ErrField(err))
	}
	return installation, nil
}

// checkInstallable applies every predicate InstallSolution holds params to
// before its transaction, resolving the target and the consent prepareInstallation
// fills into params, and writes nothing. The store's own fences (the
// administrator, the generation lock and the revision compare) still decide in
// the write. A reviewed solution install runs it over every module it is about
// to install before installing any (checkReviewedModulesInstallable).
func (s *Service) checkInstallable(ctx context.Context, actorID string, params *InstallSolutionParams) error {
	params.GrantedBy = actorID
	// Composing at the store level (one transaction) skips the friendly
	// Principal.Validate() check the CreateAgentPrincipal domain path runs, so a
	// malformed identifier would otherwise surface as an opaque DB CHECK violation
	// mapped to Internal. Validate the shape here at the boundary instead.
	if !looksLikeAgentIdentifier(params.AgentIdentifier) {
		return NewStoreError(
			fmt.Errorf("agent_identifier %q must be 'publisher/name:version'", params.AgentIdentifier),
			ErrTypeValidation,
		)
	}
	// The target is resolved before the transaction, for the same reason the
	// actor type is: it is control-plane state, and reading it inside the tenant
	// transaction would reuse that transaction, where the request role holds no
	// grant on the presence relations and the read would return nothing — a
	// denied read printing as "no such target".
	//
	// Resolving is not the enforcement. A tombstone can be applied between this
	// read and the insert, so liveness is enforced in the database by
	// `installations_target_live_on_insert`, where the insert and the target row
	// are in one transaction. What this read is for is the route alias (a display
	// label) and a refusal that names the problem instead of surfacing a trigger.
	if _, err := s.prepareInstallation(ctx, params); err != nil {
		return err
	}
	if params.Kind == "solution" {
		if _, err := s.AuthorityCore(); err == nil {
			return NewStoreError(fmt.Errorf("canonical solution installation requires ReviewSolutionInstall and InstallReviewedSolution; legacy solution writes are retired"), ErrTypeValidation)
		}
	}
	if params.OwnerPrincipalID == "" {
		params.OwnerPrincipalID = actorID
	}
	// The ceiling may only name audiences this host actually serves (issue #952).
	// `allowed_audiences` used to be free text, so an installation could name a
	// consumer that does not exist and then mint for it — the audience is what
	// decides which consumer a capability is good at, so a value nothing serves is
	// a capability pointing nowhere that still passes every other check.
	//
	// Refused HERE as well as narrowed at read, and both are needed: this catches
	// a typo at the moment someone can fix it, and the read-time narrowing catches
	// the set SHRINKING later, when delivery withdraws a solution long after any
	// write.
	if err := s.RequireHostAudiences(ctx, params.AllowedAudiences); err != nil {
		return NewStoreError(err, ErrTypeValidation)
	}
	return nil
}

// GetInstallation returns one installation plus its health, resolved live from
// current authority facts (agent lifecycle, standing grant, owner admin status).
func (s *Service) GetInstallation(ctx context.Context, orgID, installationID string) (*gen.Installation, gen.InstallationHealth, error) {
	canonical, err := s.canonicalSolutionSummaries(ctx, orgID, installationID, "", gen.InstallationStatus_INSTALLATION_STATUS_UNSPECIFIED, 1)
	if err != nil {
		return nil, gen.InstallationHealth_INSTALLATION_HEALTH_UNSPECIFIED, err
	}
	if len(canonical) == 1 {
		return canonical[0].Installation, canonical[0].Health, nil
	}
	w := wool.Get(ctx).In("GetInstallation", wool.Field("installation_id", installationID))
	var installation *gen.Installation
	var health gen.InstallationHealth
	if err := s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
		var e error
		installation, health, e = s.installationStore().GetInstallation(ctx, orgID, installationID)
		return e
	}); err != nil {
		return nil, gen.InstallationHealth_INSTALLATION_HEALTH_UNSPECIFIED, w.Wrapf(err, "cannot get installation")
	}
	// A module page's record offers an update as a solution's does.
	if err := s.upgradesAvailable(ctx, []*gen.InstallationSummary{{Installation: installation}}); err != nil {
		return nil, gen.InstallationHealth_INSTALLATION_HEALTH_UNSPECIFIED, w.Wrapf(err, "cannot read whether the installation offers an update")
	}
	return installation, health, nil
}

// listInstallationsDefaultPageSize / …MaxPageSize bound the listing. The max
// mirrors the proto ceiling; the default is generous because the caller this
// exists for — a solution projection — wants an organization's whole installed
// set and would otherwise page for it on every menu read.
const (
	listInstallationsDefaultPageSize = 200
	listInstallationsMaxPageSize     = 500
)

// ListInstallations enumerates one organization's installations with the health
// resolved live beside each, so a caller rendering an installed solution as
// unavailable does not need a GetInstallation per row. Always org-scoped, so it
// runs under WithOrgTx and RLS confines it to that tenant. Cursor-paginated with
// the same over-fetch-one idiom as ListAccessibleScopes.
func (s *Service) ListInstallations(ctx context.Context, req *gen.ListInstallationsRequest) (*gen.ListInstallationsResponse, error) {
	w := wool.Get(ctx).In("ListInstallations", wool.Field("org_id", req.GetOrgId()))
	pageSize := int(req.GetPageSize())
	if pageSize <= 0 {
		pageSize = listInstallationsDefaultPageSize
	}
	if pageSize > listInstallationsMaxPageSize {
		pageSize = listInstallationsMaxPageSize
	}

	var summaries []*gen.InstallationSummary
	if err := s.store.WithOrgTx(ctx, req.GetOrgId(), func(ctx context.Context) error {
		out, e := s.installationStore().ListInstallations(ctx, req.GetOrgId(), req.GetStatus(), req.GetPageToken(), pageSize+1)
		summaries = out
		return e
	}); err != nil {
		return nil, w.Wrapf(err, "cannot list installations")
	}

	canonical, err := s.canonicalSolutionSummaries(ctx, req.GetOrgId(), "", req.GetPageToken(), req.GetStatus(), pageSize+1)
	if err != nil {
		return nil, err
	}
	summaries = mergeInstallationSummaries(summaries, canonical)
	var nextToken string
	if len(summaries) > pageSize {
		summaries = summaries[:pageSize]
		// The cursor is the last RETURNED row's key, not the over-fetched row's:
		// the next page must resume at the row after the one the caller saw.
		nextToken = summaries[pageSize-1].GetInstallation().GetId()
	}
	return &gen.ListInstallationsResponse{Installations: summaries, NextPageToken: nextToken}, nil
}

// activeTargetInstallationPageLimit bounds ActiveTargetInstallations: a cursor
// that has not ended after this many full pages is an error, never a short
// answer.
const activeTargetInstallationPageLimit = 20

// ActiveTargetInstallations answers the ids of orgID's ACTIVE installations of
// targetID, read through ListInstallations page by page. It is the admission
// read of the gateway's bearer-less module arm, asked inside
// AdmitWorkloadOperation so the gateway makes one call; the arm needs every
// row, because a seal on ANY of them is the target's own.
func (s *Service) ActiveTargetInstallations(ctx context.Context, orgID, targetID string) ([]string, error) {
	var ids []string
	token := ""
	for page := 0; page < activeTargetInstallationPageLimit; page++ {
		resp, err := s.ListInstallations(ctx, &gen.ListInstallationsRequest{
			OrgId:     orgID,
			Status:    gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE,
			PageSize:  listInstallationsMaxPageSize,
			PageToken: token,
		})
		if err != nil {
			return nil, err
		}
		for _, summary := range resp.GetInstallations() {
			installation := summary.GetInstallation()
			if installation.GetOrgId() == orgID && installation.GetTargetId() == targetID &&
				installation.GetStatus() == gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE {
				ids = append(ids, installation.GetId())
			}
		}
		if token = resp.GetNextPageToken(); token == "" {
			return ids, nil
		}
	}
	return nil, fmt.Errorf("installations of organization %s did not end within %d pages", orgID, activeTargetInstallationPageLimit)
}

// TransferInstallationOwnership reassigns the owner of record and replaces the
// co-owner succession set. The new owner must be a current org admin; the store
// fails closed otherwise.
func (s *Service) TransferInstallationOwnership(ctx context.Context, actorID, orgID, installationID, newOwnerPrincipalID string, coOwnerPrincipalIDs []string) (*gen.Installation, error) {
	w := wool.Get(ctx).In("TransferInstallationOwnership", wool.Field("installation_id", installationID))
	actorType := s.actorTypeForCreator(ctx, actorID)
	var installation *gen.Installation
	if err := s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
		var e error
		installation, e = s.installationStore().TransferInstallationOwnership(ctx, orgID, installationID, newOwnerPrincipalID, coOwnerPrincipalIDs)
		if e != nil {
			return e
		}
		return s.emitTx(ctx, actorID, actorType, EventInstallationOwnershipTransferred,
			"installation", installationID, orgID, map[string]any{
				"owner_principal_id": newOwnerPrincipalID,
			})
	}); err != nil {
		return nil, w.Wrapf(err, "cannot transfer installation ownership")
	}
	return installation, nil
}

// UninstallSolution reverses an install: it revokes the agent principal, removes
// its standing grant, and marks the installation revoked. The solution scope node
// is left in place (inert without a grant or a live agent) so a reinstall reuses
// it. Idempotent on an already-revoked installation (no second audit event).
//
// It is a NARROWING, so it applies directly (narrow): every revocation and its
// audit event commit in one control-plane transaction. The organisation's own
// scoping is not lost: every statement below names orgID explicitly, which is
// what the tenant policy would have checked.
func (s *Service) UninstallSolution(ctx context.Context, actorID, orgID, installationID string) error {
	if err := s.refuseModuleUninstall(ctx, orgID, installationID); err != nil {
		return err
	}
	canonical, err := s.canonicalSolutionSummaries(ctx, orgID, installationID, "", gen.InstallationStatus_INSTALLATION_STATUS_UNSPECIFIED, 1)
	if err != nil {
		return err
	}
	if len(canonical) == 1 {
		core, err := s.AuthorityCore()
		if err != nil {
			return err
		}
		return core.Uninstall(ctx, authority.Person{ID: actorID, Organization: orgID}, orgID, installationID)
	}
	w := wool.Get(ctx).In("UninstallSolution", wool.Field("installation_id", installationID))
	actorType := s.actorTypeForCreator(ctx, actorID)
	if err := s.narrow(ctx, func(ctx context.Context) error {
		return s.uninstallSolutionTx(ctx, actorID, actorType, orgID, installationID)
	}); err != nil {
		return w.Wrapf(err, "cannot uninstall solution")
	}
	return nil
}

// uninstallSolutionTx is one uninstall inside the caller's organization
// transaction, shared by an operator's uninstall and an organization's deletion.
func (s *Service) uninstallSolutionTx(ctx context.Context, actorID, actorType, orgID, installationID string) error {
	installation, transitioned, err := s.installationStore().UninstallSolution(ctx, orgID, installationID)
	if err != nil {
		return err
	}
	// Only a real transition to revoked is a fact worth publishing;
	// an idempotent re-uninstall emits neither event nor audit. Publish in
	// the same transaction (outbox) so the revoke and its event are atomic.
	if !transitioned {
		return nil
	}
	// Every grant this installation's exposure CAUSED at the modules it reaches
	// goes with the installation, in this transaction and this narrowing. The
	// cause itself — a team's grant at this installation's own authority root —
	// is left as it is, exactly as the scope node is, so a reinstall re-exposes
	// the solution to the same teams; what must not survive is reach into
	// ANOTHER module that only this installation's declaration justified.
	//
	// The cause is named by its NODE rather than by a path resolved after the
	// row was revoked: the installation row carries its root node id, so nothing
	// here has to read back a row it has already changed.
	if err := s.revokeDerivedGrantsTx(ctx, actorID, orgID, "", installation.GetRootScopeNodeId()); err != nil {
		return err
	}
	if err := s.publishLifecycleEvent(ctx, EventInstallationRevoked, orgID,
		installation.GetRootScopeNodeId(), actorID, map[string]any{
			"installation_id": installationID,
			"target_id":       installation.GetTargetId(),
		}); err != nil {
		return err
	}
	return s.emitTx(ctx, actorID, actorType, EventInstallationRevoked,
		"installation", installationID, orgID, map[string]any{
			"target_id": installation.GetTargetId(),
		})
}

// ErrSolutionTargetNotInstallable reports that a target cannot be installed: it
// does not exist, it has been withdrawn, or its binding's newest applied
// generation is not a present one.
var ErrSolutionTargetNotInstallable = errors.New("solution target is not installable")

// ListAvailableSolutions is the catalogue an administrator installs from:
// accepted applied state, never the diagnostic binding listing.
//
// It pages exactly as ListInstallations does — over-fetch one row and use the
// last RETURNED row's key as the cursor — so the two listings an administration
// screen reads side by side behave the same way.
func (s *Service) ListAvailableSolutions(
	ctx context.Context, orgID, pageToken string, pageSize int,
) ([]*AvailableSolutionTarget, string, error) {
	if pageSize <= 0 {
		pageSize = listInstallationsDefaultPageSize
	}
	if pageSize > listInstallationsMaxPageSize {
		pageSize = listInstallationsMaxPageSize
	}
	snapshot := s.moduleRegistrySnapshot()
	if err := s.fenceModuleRegistrySnapshot(ctx, snapshot); err != nil {
		return nil, "", err
	}
	var available []*AvailableSolutionTarget
	// Filter before paginating. A page consisting only of forbidden tenants
	// must not hide an eligible entry on a later page.
	cursor := pageToken
	for len(available) <= pageSize {
		var batch []*AvailableSolutionTarget
		if err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
			var err error
			batch, err = s.store.ListAvailableSolutionTargets(ctx, AvailableSolutionQuery{OrgID: orgID, Cursor: cursor, Limit: pageSize + 1, IncludeSources: true})
			return err
		}); err != nil {
			return nil, "", err
		}
		for _, target := range batch {
			if _, _, err := installationRegistryEntry(snapshot, target.BindingID, orgID); err == nil {
				available = append(available, target)
			}
		}
		if len(batch) < pageSize+1 {
			break
		}
		cursor = batch[len(batch)-1].TargetID
	}
	next := ""
	if len(available) > pageSize {
		available = available[:pageSize]
		next = available[pageSize-1].TargetID
	}
	return available, next, s.modulePageRoles(ctx, available)
}

// modulePageRoles names, on each module of available, the roles the core
// composes it with: a module declaring roles is a module page, whose access
// an administrator sets up (SetUpModulePage). A host without the core, or a
// module it does not compose, names none.
//
// The composition is read once, in one transaction and one statement, however
// many modules the listing names: a listing is read on every delivery pass for
// every organization and again around every install, so a read per module made
// each delivery cost the square of what the host composes.
func (s *Service) modulePageRoles(ctx context.Context, available []*AvailableSolutionTarget) error {
	if _, err := s.AuthorityCore(); err != nil {
		return nil
	}
	if !slices.ContainsFunc(available, func(target *AvailableSolutionTarget) bool { return target.Kind == "module" }) {
		return nil
	}
	composed, err := s.composedModules(ctx)
	if err != nil {
		return err
	}
	for _, target := range available {
		if target.Kind != "module" {
			continue
		}
		if m, ok := composed[target.RouteAlias]; ok {
			target.Roles = slices.Sorted(maps.Keys(m.Roles))
		}
	}
	return nil
}

// composedModules is every module the core composes, by name, as its delivery
// declared it: Service.Composed for the whole composition, read in one
// transaction. A host whose store keeps no core records composes none.
func (s *Service) composedModules(ctx context.Context) (map[string]domain.Module, error) {
	cores, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return nil, nil
	}
	var modules []domain.Module
	if err := cores.AuthorityCoreWithConsent(nil).Read(ctx, func(tx authority.Tx) (err error) {
		modules, err = tx.Modules()
		return err
	}); err != nil {
		return nil, err
	}
	composed := make(map[string]domain.Module, len(modules))
	for _, m := range modules {
		composed[m.Name] = m
	}
	return composed, nil
}

// refuseModuleUninstall refuses a person's uninstall of a module's
// installation, as the core's Uninstall does: every module is installed by
// composition in every organization, so only its delivered withdrawal retires
// it (the next composition pass would install it again).
func (s *Service) refuseModuleUninstall(ctx context.Context, orgID, installationID string) error {
	inst, _, err := s.GetInstallation(ctx, orgID, installationID)
	if err != nil || inst.GetTargetId() == "" {
		return nil // The uninstall itself says what is wrong with the id.
	}
	target, err := s.availableTarget(ctx, orgID, inst.GetTargetId())
	if err != nil {
		return nil // A target no longer offered is retired already.
	}
	if target.Kind == "module" {
		return domain.Refuse("%s is a module, installed by composition in every organization: nobody uninstalls it, and only its delivered withdrawal retires it", target.RouteAlias)
	}
	return nil
}
