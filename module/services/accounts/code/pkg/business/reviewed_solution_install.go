package business

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	installationv1 "accounts/pkg/gen/host/installation/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/wool"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

type solutionBundleStore interface {
	CanonicalInstallationSetupStore
	ModuleInstallationPrerequisite(context.Context, string, string, uint64) (ModuleInstallationPrerequisite, error)
	RecordSolutionPrerequisites(context.Context, domain.Installation, []ModuleInstallationPrerequisite) error
}

// ReviewSolutionInstall uses the shared offer and the existing host
// catalogue/module consent owner. It creates no installation, grant or job.
// Its target is any role-gated target the core offers: a solution, or a
// module page declaring roles, which is reviewed, installed, converged and set
// up exactly as a solution is; the core refuses a module without roles, which
// is installed by a closure and never chosen.
func (s *Service) ReviewSolutionInstall(ctx context.Context, caller authority.Person, org, targetID string) (*gen.ReviewedSolutionInstall, error) {
	return s.reviewSolutionInstall(ctx, caller, org, targetID, NewIDString(), "")
}

// ReviewSolutionInstallAs binds an explicit machine-role request to the consent
// operation. A solution's signed declaration selects its installation role.
func (s *Service) ReviewSolutionInstallAs(ctx context.Context, caller authority.Person, org, targetID, role string) (*gen.ReviewedSolutionInstall, error) {
	return s.reviewSolutionInstall(ctx, caller, org, targetID, NewIDString(), role)
}

func (s *Service) reviewSolutionInstall(ctx context.Context, caller authority.Person, org, targetID, operation, requestedRole string) (*gen.ReviewedSolutionInstall, error) {
	if uuid.Validate(operation) != nil {
		return nil, domain.Malformed("installation operation must be a UUID")
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return nil, err
	}
	available, err := s.availableTarget(ctx, org, targetID)
	if err != nil {
		// Whether a target exists is answered to an administrator of org
		// alone (the core's Offers admits nobody else): anyone else is
		// refused as for a target they may not approve, so a member cannot
		// tell a delivered target id from a missing one, as the core refuses
		// before it looks a target up.
		if _, refused := core.Offers(ctx, caller, org); isDenied(refused) {
			return nil, reviewRefused(targetID)
		}
		return nil, err
	}
	offer, err := core.ReviewOffer(ctx, caller, org, available.RouteAlias)
	if isDenied(err) {
		return nil, reviewRefused(targetID)
	}
	if err != nil {
		return nil, err
	}
	if offer.Approval.TargetID == "" {
		return nil, reviewRefused(targetID)
	}
	if offer.Module.Kind == domain.KindSolution {
		if _, declared := offer.Module.Roles[domain.SolutionRole]; !declared || offer.Module.InstallationRole != domain.SolutionRole {
			return nil, domain.NotNow("%q must declare and select the solution installation role before installation", offer.Module.Principal)
		}
		if requestedRole != "" && requestedRole != domain.SolutionRole {
			return nil, domain.Refuse("role %q cannot override the declared installation role %q", requestedRole, domain.SolutionRole)
		}
	} else if offer.Module.InstallationRole == "" {
		if requestedRole == "" {
			return nil, domain.NotNow("%q declares no installation authority; its owner must declare it before installation", offer.Module.Principal)
		}
		offer.Module.InstallationRole = requestedRole
	}
	target, err := s.ResolveInstallationPrincipal(ctx, org, offer.Module.Principal)
	if err != nil {
		return nil, err
	}
	if target.TargetID != targetID || target.AppliedGeneration != offer.Approval.Generation {
		return nil, domain.NotNow("solution delivery changed; review again")
	}
	release, digest, lines, err := s.reviewedTargetDelivery(ctx, target)
	if err != nil {
		return nil, err
	}
	a := offer.Approval
	review := &gen.ReviewedSolutionInstall{Principal: offer.Module.Principal, SourceLines: lines, OrgId: org, ActorId: caller.ID, TargetId: targetID, Target: target.RouteAlias,
		BindingId: target.BindingID, Release: release, DeliveryDigest: digest, InstallationRole: offer.Module.InstallationRole,
		Approval: &installationv1.ConsentApproval{TargetId: a.TargetID, Generation: a.Generation, ExpectedRevision: a.ExpectedRevision, Digest: a.Digest,
			ReachDigest: a.ReachDigest, OperationId: operation}}
	if review.ApprovedRoles, err = approvedRoles(offer.Installation); err != nil {
		return nil, err
	}
	dependencies, err := SolutionInstallationDependencies(offer)
	if err != nil {
		return nil, err
	}
	if disagreement := closureDisagreement(offer, dependencies); disagreement != "" {
		// The core answers the closure too (ReviewedOffer.Closure); the host's
		// walker follows the same rule (a role-gated target reached is chosen
		// by its own review and never walked) and adds what the review shows,
		// so a disagreement is a defect, said, never silently resolved.
		wool.Get(ctx).In("ReviewSolutionInstall").Warn("the core's closure and the host's reviewed dependencies disagree", wool.Field("target", offer.Module.Name), wool.Field("disagreement", disagreement))
	}
	for _, dependency := range dependencies {
		entry := &gen.ReviewedSupportingModule{Principal: dependency.Principal, Required: dependency.Required, ReachedFrom: dependency.ReachedFrom}
		review.Modules = append(review.Modules, entry)
		if !dependency.Required {
			continue
		} // Optional presence never creates consent.
		target, err := s.ResolveInstallationPrincipal(ctx, org, dependency.Principal)
		if err != nil {
			return nil, err
		}
		if target.Kind != "module" || target.AppliedGeneration != dependency.Module.Generation {
			return nil, domain.NotNow("%s delivery changed; review again", dependency.Describe())
		}
		entry.TargetId, entry.Target, entry.BindingId = target.TargetID, target.RouteAlias, target.BindingID
		entry.Release, entry.DeliveryDigest, entry.SourceLines, err = s.reviewedTargetDelivery(ctx, target)
		if err != nil {
			return nil, err
		}
		entry.InstallationRole = dependency.Module.InstallationRole
		entry.Approval = &installationv1.ConsentApproval{TargetId: target.TargetID, Generation: target.AppliedGeneration,
			OperationId: uuid.NewSHA1(uuid.MustParse(operation), []byte(dependency.Principal)).String()}
		snapshot := s.moduleRegistrySnapshot()
		_, grant, err := installationRegistryEntry(snapshot, target.BindingID, org)
		if err != nil {
			return nil, err
		}
		scope := FullInstallationScope(grant)
		if target.Installed {
			inst, err := s.heldTargetInstallation(ctx, org, target.TargetID)
			if err != nil {
				return nil, err
			}
			var state *InstallationAuthorityState
			err = s.store.WithOrgTx(ctx, org, func(ctx context.Context) error {
				var err error
				state, err = s.store.(InstallationScopeStore).InstallationAuthorityState(ctx, org, inst.Id)
				return err
			})
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(state.Scope)
			if err != nil {
				return nil, err
			}
			_, active, err := s.moduleConsent(dependency.Principal, raw, snapshot.envelopeRevision)
			if err != nil {
				return nil, err
			}
			if !active || inst.Status != gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE {
				return nil, domain.NotNow("%s has insufficient current consent; review its access before installing this solution", dependency.Describe())
			}
			entry.ReuseInstallationId, entry.Approval.ExpectedRevision, scope = inst.Id, state.Revision, state.Scope
		} else if entry.InstallationRole = supportingInstallationRole(dependency.Module); entry.InstallationRole != domain.NoInstallationRole {
			return nil, domain.NotNow("%s cannot be installed automatically: its installation authority is absent or unsupported", dependency.Describe())
		} else {
			// Revoked history still owns the revision a fresh consent must name.
			for token := ""; ; {
				page, err := s.ListInstallations(ctx, &gen.ListInstallationsRequest{OrgId: org, PageToken: token, PageSize: listInstallationsMaxPageSize})
				if err != nil {
					return nil, err
				}
				for _, row := range page.Installations {
					if inst := row.GetInstallation(); inst.GetTargetId() == target.TargetID {
						entry.Approval.ExpectedRevision = max(entry.Approval.ExpectedRevision, inst.GetRevision())
					}
				}
				if token = page.NextPageToken; token == "" {
					break
				}
			}
		}
		raw, err := json.Marshal(scope)
		if err != nil {
			return nil, err
		}
		entry.Scope = string(raw)
	}
	return review, nil
}

// availableTarget is targetID as this host offers it to org; one it does not
// offer is not available to review.
// reviewRefused is the one answer a caller who may not approve targetID's
// installation gets, whether the target exists, is held by them or not: it
// names the target as they asked for it, and who approves.
func reviewRefused(targetID string) error {
	return domain.Refuse("installing or updating %s is approved by an administrator or owner of the organization, and a module page's update also by the holder of its admin role", targetID)
}

// isDenied is whether err is the core's refusal of the caller.
func isDenied(err error) bool {
	code, ok := domain.CodeOf(err)
	return ok && code == domain.Denied
}

func (s *Service) availableTarget(ctx context.Context, org, targetID string) (*AvailableSolutionTarget, error) {
	var targets []*AvailableSolutionTarget
	err := s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		targets, err = s.store.ListAvailableSolutionTargets(ctx, AvailableSolutionQuery{OrgID: org, TargetID: targetID, Limit: 1})
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(targets) != 1 {
		return nil, domain.NotNow("the reviewed target is not available")
	}
	return targets[0], nil
}

func (s *Service) reviewedTargetDelivery(ctx context.Context, target *AvailableSolutionTarget) (release, digest string, lines *gen.SourceLines, err error) {
	err = s.store.WithControlPlane(ctx, func(ctx context.Context) error {
		record, err := s.store.GetSolutionHostBindingForUpdate(ctx, target.BindingID)
		if err != nil {
			return err
		}
		if record == nil || record.Applied == nil || record.Applied.Removed || record.Applied.Generation != target.AppliedGeneration {
			return domain.NotNow("delivery changed for target %q; review again", target.TargetID)
		}
		release, digest = record.Applied.Release, record.Applied.Digest
		if m := measurementManifest(record); m != nil {
			lines = releaseLines(m)
		}
		return nil
	})
	return
}

// ReviewStale says what has moved since review, or is nil while review still
// names what is delivered: the target composed by the core and applied by this
// host at the generation it was reviewed at, with the delivery digest it
// reviewed, and every required supporting module at the generation and digest
// it reviewed. Replaying a review that is stale is refused every time
// (INSTALLATION_APPROVAL_GENERATION_CHANGED, or a module changed since
// review), so a pending attempt is resumed from its review only while it is
// current and reviewed afresh otherwise. A read that fails is answered as its
// error: the fresh review then says why too.
func (s *Service) ReviewStale(ctx context.Context, review *gen.ReviewedSolutionInstall) error {
	core, err := s.AuthorityCore()
	if err != nil {
		return err
	}
	reviewed := review.GetApproval().GetGeneration()
	m, err := core.Composed(ctx, review.GetTarget())
	if err != nil {
		return err
	}
	if m.Generation != reviewed {
		return fmt.Errorf("%s is composed at generation %d, reviewed at %d", review.GetTarget(), m.Generation, reviewed)
	}
	target, err := s.availableTarget(ctx, review.GetOrgId(), review.GetTargetId())
	if err != nil {
		return err
	}
	if target.BindingID != review.GetBindingId() || target.AppliedGeneration != reviewed {
		return fmt.Errorf("%s is applied from %s at generation %d, reviewed from %s at %d", review.GetTarget(), target.BindingID, target.AppliedGeneration, review.GetBindingId(), reviewed)
	}
	if _, digest, _, err := s.reviewedTargetDelivery(ctx, target); err != nil {
		return err
	} else if digest != review.GetDeliveryDigest() {
		return fmt.Errorf("%s is delivered as %s, reviewed as %s", review.GetTarget(), digest, review.GetDeliveryDigest())
	}
	for _, module := range review.GetModules() {
		if !module.GetRequired() {
			continue
		}
		if _, err := s.reviewedModuleTarget(ctx, review.GetOrgId(), module); err != nil {
			return err
		}
	}
	return nil
}

// InstallReviewedSolution preserves the entire original review on the canonical
// pending row before any module work. Core authorizes each continuation, while
// the existing module installer records each separate module consent.
//
// It is an administrator's install, and it assigns access: each role the
// target declares goes to the team access names for it, or else to the
// organization's team named `<target>-<role>`, created when absent
// (resolveInstallationAccess). The assignment is recorded on the plan, and
// once the installation is active, by this call or by the resumed attempt
// that activates it, the installer joins the teams of the roles they took and
// every role is granted to its team. An upgrade of an active installation
// keeps its grants and teams, and assigns each role the upgrade adds to its
// conventional team (upgradeAccess): every role a target declares has a team.
//
// Its caller is an administrator of org, or, for a module page's upgrade, a
// holder of the page's admin role, as the core decides (installationsAt).
//
// What of that access could not be applied once the installation is active
// (a team that cannot be created, a grant or membership refused) is answered
// in InstalledSolution.AccessProblems, role by role; the installation stands.
func (s *Service) InstallReviewedSolution(ctx context.Context, caller authority.Person, org string, review *gen.ReviewedSolutionInstall, access InstallAccess) (InstalledSolution, error) {
	return s.installReviewedSolution(ctx, caller, org, review, reviewedInstall{assignAccess: true, access: access})
}

// InstalledSolution is an install's answer: the installation, and each part
// of the access the install assigned that could not be applied.
type InstalledSolution struct {
	domain.Installation
	AccessProblems []AccessProblem
}

// InstallReviewedSolutionAs installs a review made by ReviewSolutionInstallAs
// with the role it was made with (resuming it names the same role), and
// assigns access exactly as InstallReviewedSolution does.
func (s *Service) InstallReviewedSolutionAs(ctx context.Context, caller authority.Person, org string, review *gen.ReviewedSolutionInstall, role string, access InstallAccess) (InstalledSolution, error) {
	return s.installReviewedSolution(ctx, caller, org, review, reviewedInstall{role: role, assignAccess: true, access: access})
}

// reviewedInstall is what an install asks beside its review: the machine role
// and owner it requests, and whether, and to which teams, it assigns access.
type reviewedInstall struct {
	role, owner  string
	assignAccess bool
	access       InstallAccess
}

// Older clients discard all graph fields. Only that complete omission may
// match the corresponding server review. Keep every approval, identity,
// binding, operation, digest and scope in the original comparison.
func matchesReviewedInstall(trusted, supplied *gen.ReviewedSolutionInstall) bool {
	if proto.Equal(trusted, supplied) {
		return true
	}
	if trusted == nil || supplied == nil || supplied.Principal != "" || supplied.SourceLines != nil {
		return false
	}
	for _, m := range supplied.Modules {
		if m == nil || len(m.ReachedFrom) > 0 || m.SourceLines != nil {
			return false
		}
	}
	legacy := proto.Clone(trusted).(*gen.ReviewedSolutionInstall)
	legacy.Principal = ""
	legacy.SourceLines = nil
	for _, m := range legacy.Modules {
		m.ReachedFrom = nil
		m.SourceLines = nil
	}
	return proto.Equal(legacy, supplied)
}

func (s *Service) installReviewedSolution(ctx context.Context, caller authority.Person, org string, review *gen.ReviewedSolutionInstall, request reviewedInstall) (InstalledSolution, error) {
	requestedRole, requestedOwner := request.role, request.owner
	if review == nil || review.OrgId != org || review.ActorId != caller.ID || review.Approval == nil {
		return InstalledSolution{}, domain.Refuse("the installation review belongs to another actor or organization")
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return InstalledSolution{}, err
	}
	all, administrator, err := s.installationsAt(ctx, core, caller, org, review.Target)
	if err != nil {
		return InstalledSolution{}, err
	}
	upgrade, upgraded := false, ""
	for _, inst := range all {
		if inst.Target != review.Target || (inst.Status != domain.Pending && inst.Status != domain.Active) {
			continue
		}
		if inst.Status == domain.Active {
			upgrade, upgraded = true, inst.ID
		}
		if inst.Consent.OperationID != review.Approval.OperationId {
			// A fresh review must pass reconstruction and core's revision
			// fence below: on a pending attempt it supersedes it; on an
			// active installation it is an upgrade to the delivered offer,
			// or refused by the core as already installed when it approves
			// the offer the installation already holds.
			continue
		}
		plan, err := s.store.(CanonicalInstallationSetupStore).SolutionInstallationPlan(ctx, org, inst.ID)
		if code, ok := domain.CodeOf(err); ok && code == domain.NotFound && inst.Status == domain.Active {
			// An active installation whose receipt is this review's operation
			// and that records no plan is a module page's upgrade already
			// recorded (a page's plan is carried, never kept): the review
			// sent again is answered the installation, as the core replays it.
			return InstalledSolution{Installation: inst}, nil
		}
		if err != nil {
			return InstalledSolution{Installation: inst}, err
		}
		if !matchesReviewedInstall(plan.Review, review) || plan.RequestedRole != requestedRole || plan.RequestedOwner != requestedOwner {
			return InstalledSolution{Installation: inst}, domain.NotNow("pending installation has a different original review")
		}
		return s.continueCanonicalSolution(ctx, core, caller, inst, plan)
	}
	current, err := s.reviewSolutionInstall(ctx, caller, org, review.TargetId, review.Approval.OperationId, requestedRole)
	if err != nil {
		return InstalledSolution{}, err
	}
	if !matchesReviewedInstall(current, review) {
		return InstalledSolution{}, domain.NotNow("installation review changed; review the solution and supporting access again")
	}
	review = current // Persist only the server projection, including on older clients.
	a := review.Approval
	plan := SolutionInstallationPlan{Organization: org, Target: review.Target, MachineRole: review.InstallationRole, RequestedRole: requestedRole, RequestedOwner: requestedOwner,
		HostTargetID: review.TargetId, BindingID: review.BindingId, Release: review.Release, DeliveryDigest: review.DeliveryDigest,
		Review: review, Approval: domain.ConsentApproval{TargetID: a.TargetId,
			Generation: a.Generation, ExpectedRevision: a.ExpectedRevision, Digest: a.Digest, ReachDigest: a.ReachDigest, OperationID: a.OperationId}}
	// Check first: a supporting module that would be refused refuses the
	// whole install here, before the core records a pending attempt and
	// before any module is installed.
	if err := s.checkReviewedModulesInstallable(ctx, org, review); err != nil {
		return InstalledSolution{}, err
	}
	if !administrator {
		// The holder of a page's admin role approves its update and
		// nothing beyond it: a supporting module the organization does not
		// have yet is installed by an administrator's review.
		for _, reviewed := range review.GetModules() {
			if reviewed.GetRequired() && reviewed.GetReuseInstallationId() == "" {
				return InstalledSolution{}, domain.Refuse("approving the update of %s installs %s, which an administrator or owner of the organization approves", review.Target, reviewed.GetPrincipal())
			}
		}
	}
	var approvedBefore map[string]string
	switch {
	case request.assignAccess && !upgrade:
		target, err := core.Composed(ctx, review.Target)
		if err != nil {
			return InstalledSolution{}, err
		}
		if plan.Access, err = s.resolveInstallationAccess(ctx, caller, org, target.Name, authority.RoleTeams(target), request.access); err != nil {
			return InstalledSolution{}, err
		}
	case request.assignAccess:
		// An update keeps the teams its installation holds and assigns each
		// role it adds to that role's conventional team (upgradeAccess): it
		// assigns no team it is asked for, so a request naming one is refused
		// by name rather than dropped without a word.
		if asked := request.access.named(); len(asked) > 0 {
			return InstalledSolution{}, domain.Refuse("updating %s keeps the teams its installation holds and gives each role it adds its own team; it assigns none it is asked for (%s): set up who holds a role after the update", review.Target, strings.Join(asked, ", "))
		}
		if approvedBefore, err = core.RoleTeamsOf(ctx, upgraded); err != nil {
			return InstalledSolution{}, err
		}
	}
	ctx = WithSolutionInstallationPlan(ctx, plan)
	step, err := s.installStepFor(ctx, core, review.Target)
	if err != nil {
		return InstalledSolution{}, err
	}
	inst, err := core.Install(ctx, caller, org, review.Target, requestedRole, requestedOwner, &plan.Approval, step)
	if err != nil {
		return InstalledSolution{Installation: inst}, err
	}
	if request.assignAccess && upgrade {
		return InstalledSolution{Installation: inst, AccessProblems: s.upgradeAccess(ctx, core, caller, inst, approvedBefore, administrator)}, nil
	}
	return InstalledSolution{Installation: inst, AccessProblems: s.applyInstallationAccess(ctx, caller, inst, plan.Access)}, nil
}

// installationsAt are org's installations as caller may approve target's:
// every one, to an administrator or owner of org (administrator); to the
// holder of a module page's admin role, whom the core admits to approve
// the page's upgrade (its approver), the page's active installation alone.
// Anyone else is refused as the core refuses a person who administers
// nothing.
func (s *Service) installationsAt(ctx context.Context, core *authority.Service, caller authority.Person, org, target string) ([]domain.Installation, bool, error) {
	all, refused := core.Installations(ctx, caller, org)
	if code, ok := domain.CodeOf(refused); refused == nil || !ok || code != domain.Denied {
		return all, refused == nil, refused
	}
	offer, err := core.ReviewOffer(ctx, caller, org, target)
	if code, ok := domain.CodeOf(err); err != nil && (!ok || code != domain.Denied) {
		return nil, false, err
	}
	// The approval tuple is answered to an approver alone; a member who
	// holds another role on the page reads the offer without it.
	if err != nil || offer.Approval.TargetID == "" || offer.Module.Kind == domain.KindSolution || offer.Installation.Status != domain.Active {
		return nil, false, refused
	}
	return []domain.Installation{offer.Installation}, false, nil
}

// upgradeAccess assigns, once inst's upgrade is recorded, each role the
// approved declaration declares that the one before it (approvedBefore, the
// core's RoleTeamsOf) did not to its conventional team, as an install assigns
// a role nobody named a team for; every other role keeps its grants. Teams are
// the organization's, so an approver who is no administrator (a page's
// admin) is told each added role waits for one instead.
func (s *Service) upgradeAccess(ctx context.Context, core *authority.Service, caller authority.Person, inst domain.Installation, approvedBefore map[string]string, administrator bool) []AccessProblem {
	approved, err := core.RoleTeamsOf(ctx, inst.ID)
	if err != nil {
		return []AccessProblem{{Role: "every role", Problem: fmt.Sprintf("the roles the update approved could not be read: %v", err)}}
	}
	added := map[string]string{}
	for role, team := range approved {
		if _, held := approvedBefore[role]; !held {
			added[role] = team
		}
	}
	if administrator {
		return s.applyInstallationAccess(ctx, caller, inst, &InstallationAccess{Conventional: added, Installer: caller.ID})
	}
	var problems []AccessProblem
	for _, role := range slices.Sorted(maps.Keys(added)) {
		problems = append(problems, AccessProblem{Role: role, Problem: fmt.Sprintf("the update adds it; an administrator of the organization gives it its team %s", added[role])})
	}
	return problems
}

// installStepFor is the install step the core runs for target: one that
// declares an install endpoint (DeclaresInstallStep) converges its closure and
// runs its setup through the durable queue (AuthorityInstallStep); one that
// declares none, a module page, converges its closure and nothing more, and
// the installation is active as soon as the core records it.
func (s *Service) installStepFor(ctx context.Context, core *authority.Service, target string) (authority.InstallStep, error) {
	m, err := core.Composed(ctx, target)
	if err != nil {
		return nil, err
	}
	if DeclaresInstallStep(m) {
		return s.AuthorityInstallStep(), nil
	}
	return s.convergeClosureStep, nil
}

// convergeClosureStep is the whole install step of a target without an
// install endpoint: every supporting module its review reached is installed or
// reused, and the witnesses are recorded on the plan for the activation fence.
func (s *Service) convergeClosureStep(ctx context.Context, inst domain.Installation) error {
	_, err := s.ConvergeReviewedClosure(ctx, inst)
	return err
}

// ConvergeReviewedClosure installs or reuses every supporting module the
// reviewed plan of inst reached, and records the witnesses the activation
// fence compares. It reports whether inst is an upgrade in flight: the plan
// then is the one reviewed for this attempt, carried by the caller, and its
// witnesses ride on it for the core's write, since the row still holds the
// consent that stands until the core moves it.
func (s *Service) ConvergeReviewedClosure(ctx context.Context, inst domain.Installation) (upgrade bool, err error) {
	bundle, ok := s.store.(solutionBundleStore)
	if !ok {
		return false, domain.NotNow("INSTALLATION_SETUP_UNAVAILABLE: the host cannot converge supporting modules")
	}
	return s.convergeReviewedModules(ctx, inst, bundle)
}

// reviewedPlanFor is the plan the install step of inst converges: the one the
// row records (a fresh install, or its retry), or, when the row's consent is
// another operation than inst's, the one reviewed for the upgrade in flight,
// carried in the context by installReviewedSolution.
func (s *Service) reviewedPlanFor(ctx context.Context, inst domain.Installation, store solutionBundleStore) (plan SolutionInstallationPlan, upgrade bool, err error) {
	carried := solutionInstallationPlanRef(ctx)
	if carried != nil && carried.Organization == inst.Organization && carried.Target == inst.Target && carried.Approval.OperationID == inst.Consent.OperationID {
		// The attempt in flight: an upgrade when the row's consent is another
		// operation's, which the core moves once this step converges.
		recorded, err := store.SolutionInstallationPlan(ctx, inst.Organization, inst.ID)
		switch {
		case err == nil && recorded.Approval.OperationID == inst.Consent.OperationID:
			return recorded, false, nil
		case err == nil:
			return *carried, true, nil
		}
		if code, ok := domain.CodeOf(err); ok && code == domain.NotFound {
			return *carried, true, nil
		}
		return plan, false, err
	}
	recorded, err := store.SolutionInstallationPlan(ctx, inst.Organization, inst.ID)
	if err != nil {
		return plan, false, err
	}
	if recorded.Approval.OperationID != inst.Consent.OperationID {
		return plan, false, domain.NotNow("INSTALLATION_PLAN_CHANGED: the attempt in flight has no reviewed plan for operation %s", inst.Consent.OperationID)
	}
	return recorded, false, nil
}

func (s *Service) convergeReviewedModules(ctx context.Context, inst domain.Installation, store solutionBundleStore) (bool, error) {
	plan, upgrade, err := s.reviewedPlanFor(ctx, inst, store)
	if err != nil || plan.Review == nil {
		return upgrade, err
	}
	// A resumed attempt checks first too: what an earlier attempt installed
	// is installed again idempotently below (the same operation replays its
	// receipt), and nothing is installed when any entry would be refused.
	if err := s.checkReviewedModulesInstallable(ctx, inst.Organization, plan.Review); err != nil {
		return upgrade, err
	}
	var witnesses []ModuleInstallationPrerequisite
	for _, reviewed := range plan.Review.Modules {
		if !reviewed.Required {
			continue
		}
		target, err := s.reviewedModuleTarget(ctx, inst.Organization, reviewed)
		if err != nil {
			return upgrade, err
		}
		id := reviewed.ReuseInstallationId
		if id == "" {
			params, err := reviewedModuleInstall(inst.Organization, target, reviewed)
			if err != nil {
				return upgrade, err
			}
			installed, err := s.InstallSolution(ctx, plan.Review.ActorId, params)
			if err != nil {
				return upgrade, err
			}
			id = installed.Id
		}
		witness, err := store.ModuleInstallationPrerequisite(ctx, inst.Organization, id, s.moduleRegistrySnapshot().envelopeRevision)
		if err != nil {
			return upgrade, err
		}
		if witness.TargetID != reviewed.TargetId || witness.DeliveryDigest != reviewed.DeliveryDigest {
			return upgrade, domain.NotNow("module %q consent no longer matches review", reviewed.Principal)
		}
		if reviewed.ReuseInstallationId != "" && witness.Revision != reviewed.Approval.ExpectedRevision {
			return upgrade, domain.NotNow("module %q consent changed after review", reviewed.Principal)
		}
		witnesses = append(witnesses, witness)
	}
	if upgrade {
		// No pending row to record them on: the core's write of the upgrade
		// persists the carried plan, witnesses included.
		solutionInstallationPlanRef(ctx).Dependencies = witnesses
		return true, nil
	}
	if err := store.RecordSolutionPrerequisites(ctx, inst, witnesses); err != nil {
		return false, fmt.Errorf("record reviewed module receipts: %w", err)
	}
	return false, nil
}

// checkReviewedModulesInstallable holds every supporting module review
// installs fresh to the predicates InstallSolution holds it to
// (checkInstallable), and writes nothing: the first refusal refuses the whole
// install before any module is installed. A module the review reuses is
// installed already and is fenced by its witness instead.
func (s *Service) checkReviewedModulesInstallable(ctx context.Context, org string, review *gen.ReviewedSolutionInstall) error {
	for _, reviewed := range review.GetModules() {
		if !reviewed.Required || reviewed.ReuseInstallationId != "" {
			continue
		}
		target, err := s.reviewedModuleTarget(ctx, org, reviewed)
		if err != nil {
			return err
		}
		params, err := reviewedModuleInstall(org, target, reviewed)
		if err != nil {
			return err
		}
		if err := s.checkInstallable(ctx, review.ActorId, params); err != nil {
			return err
		}
	}
	return nil
}

// reviewedModuleTarget is the host target a reviewed supporting module names,
// refused when its delivery moved since the review.
func (s *Service) reviewedModuleTarget(ctx context.Context, org string, reviewed *gen.ReviewedSupportingModule) (*AvailableSolutionTarget, error) {
	target, err := s.ResolveInstallationPrincipal(ctx, org, reviewed.Principal)
	if err != nil {
		return nil, err
	}
	_, digest, _, err := s.reviewedTargetDelivery(ctx, target)
	if err != nil {
		return nil, err
	}
	if target.TargetID != reviewed.TargetId || target.BindingID != reviewed.BindingId || target.AppliedGeneration != reviewed.GetApproval().GetGeneration() || digest != reviewed.DeliveryDigest {
		return nil, domain.NotNow("module %q changed since review: applied from %s at generation %d as %s, reviewed from %s at %d as %s", reviewed.Principal,
			target.BindingID, target.AppliedGeneration, digest, reviewed.BindingId, reviewed.GetApproval().GetGeneration(), reviewed.DeliveryDigest)
	}
	return target, nil
}

// reviewedModuleInstall is the install of one reviewed supporting module:
// its target, the scope and the approval the review carries.
func reviewedModuleInstall(org string, target *AvailableSolutionTarget, reviewed *gen.ReviewedSupportingModule) (*InstallSolutionParams, error) {
	scope, err := ParseInstallationScope(reviewed.Scope)
	if err != nil {
		return nil, err
	}
	a := reviewed.Approval
	return &InstallSolutionParams{OrgID: org, TargetID: target.TargetID,
		AgentIdentifier: target.ReleasePublisher + "/" + target.ReleaseName + ":" + target.ReleaseVersion, Scope: &scope,
		Approval: &InstallationApproval{TargetID: a.TargetId, Generation: a.Generation, ExpectedRevision: a.ExpectedRevision, OperationID: a.OperationId}}, nil
}

// InstallAuthoritySolution adapts the existing single-target consent. It may
// reuse supporting consent, but cannot approve additional module installations.
func (s *Service) InstallAuthoritySolution(ctx context.Context, caller authority.Person, org, target, role, owner string, approval *domain.ConsentApproval) (domain.Installation, error) {
	core, err := s.AuthorityCore()
	if err != nil {
		return domain.Installation{}, err
	}
	if approval == nil {
		return domain.Installation{}, domain.NotNow("INSTALLATION_APPROVAL_REQUIRED: review the solution before installation")
	}
	installed, _, err := s.installationsAt(ctx, core, caller, org, target)
	if err != nil {
		return domain.Installation{}, err
	}
	for _, inst := range installed {
		if inst.Target != target || inst.Consent.OperationID != approval.OperationID || (inst.Status != domain.Active && inst.Status != domain.Pending) {
			continue
		}
		plan, err := s.store.(CanonicalInstallationSetupStore).SolutionInstallationPlan(ctx, org, inst.ID)
		if err != nil {
			return inst, err
		}
		if plan.Approval != *approval || plan.RequestedRole != role || plan.RequestedOwner != owner {
			return inst, domain.NotNow("INSTALLATION_APPROVAL_OPERATION_CONFLICT: the original installation inputs changed")
		}
		done, err := s.continueCanonicalSolution(ctx, core, caller, inst, plan)
		return done.Installation, err
	}
	module, err := core.Composed(ctx, target)
	if err != nil {
		return domain.Installation{}, err
	}
	resolved, err := s.ResolveInstallationPrincipal(ctx, org, module.Principal)
	if err != nil {
		return domain.Installation{}, err
	}
	review, err := s.reviewSolutionInstall(ctx, caller, org, resolved.TargetID, approval.OperationID, role)
	if err != nil {
		return domain.Installation{}, err
	}
	a := review.Approval
	switch {
	case a.TargetId != approval.TargetID || a.Generation != approval.Generation:
		return domain.Installation{}, domain.NotNow("INSTALLATION_APPROVAL_GENERATION_CHANGED: review the current delivery again")
	case a.Digest != approval.Digest:
		return domain.Installation{}, domain.NotNow("INSTALLATION_APPROVAL_DIGEST_CHANGED: review the current authority again")
	case a.ExpectedRevision != approval.ExpectedRevision:
		return domain.Installation{}, domain.NotNow("INSTALLATION_APPROVAL_REVISION_CHANGED: review the current installation again")
	case a.ReachDigest != approval.ReachDigest:
		return domain.Installation{}, domain.NotNow("INSTALLATION_APPROVAL_REACH_CHANGED: what the offer's roles reach changed, or the approval names no reach; review and approve again")
	}
	for _, dependency := range review.Modules {
		if dependency.Required && dependency.ReuseInstallationId == "" {
			return domain.Installation{}, domain.NotNow("module %q requires the combined installation review", dependency.Principal)
		}
	}
	done, err := s.installReviewedSolution(ctx, caller, org, review, reviewedInstall{role: role, owner: owner})
	return done.Installation, err
}

// closureDisagreement compares the modules the core's closure names with the
// required, delivered dependencies the host's walker found, by name; empty
// when they agree. The core lists what installing the target brings along;
// the host's walker lists what the review consents to, so the two must name
// the same supporting modules.
func closureDisagreement(offer authority.ReviewedOffer, dependencies []SolutionDependency) string {
	names := map[string]string{}
	for _, m := range offer.Modules {
		names[m.Principal] = m.Name
	}
	var walked []string
	for _, d := range dependencies {
		if d.Required && d.Delivered {
			walked = append(walked, names[d.Principal])
		}
	}
	slices.Sort(walked)
	core := slices.Clone(offer.Closure)
	slices.Sort(core)
	if slices.Equal(walked, core) {
		return ""
	}
	return fmt.Sprintf("the core's closure is %v, the host's walker found %v", core, walked)
}

// supportingInstallationRole is the standing role a required supporting
// module is installed holding; its delivered declaration decides. "none"
// declares no standing machine authority and a named role is its own. A
// manifest that declares neither an installation role nor any role at all
// (one written before the declaration existed) leaves this host nothing to
// select, so the module is installed holding none: all a solution's closure
// asks of it is to be installed, because the authority core issues a token
// toward a module in an organization only where that module has an
// installation. A module that declares roles is a module page, chosen by its
// own review, and never a supporting module (SolutionInstallationDependencies
// skips it). A reused installation keeps whatever it holds,
// so the entry carries the declaration as written and this is read only for
// a fresh install. The store holds the same rule under its delivery locks
// (lock_module_no_standing_declaration, migration 67).
func supportingInstallationRole(m domain.Module) string {
	if undeclaredAuthorityIsNone(m) {
		return domain.NoInstallationRole
	}
	return m.InstallationRole
}

// undeclaredAuthorityIsNone says whether m declares no installation role and
// no role at all, so that no standing authority exists for a host to select.
func undeclaredAuthorityIsNone(m domain.Module) bool {
	return m.Kind == domain.KindModule && m.InstallationRole == "" && len(m.Roles) == 0
}
