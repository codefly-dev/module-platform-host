//go:build pure

package business

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"testing"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type reviewedInstallStore struct {
	Store
	InstallationStore
	targets    []*AvailableSolutionTarget
	records    map[string]*SolutionHostBindingRecord
	history    []*gen.InstallationSummary
	historyErr error
	plan       SolutionInstallationPlan
}

func (s *reviewedInstallStore) WithControlPlane(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
func (s *reviewedInstallStore) WithOrgTx(ctx context.Context, _ string, fn func(context.Context) error) error {
	return fn(ctx)
}
func (s *reviewedInstallStore) ListInstallations(_ context.Context, _ string, _ gen.InstallationStatus, cursor string, limit int) ([]*gen.InstallationSummary, error) {
	var page []*gen.InstallationSummary
	for _, row := range s.history {
		if row.Installation.Id > cursor && len(page) < limit {
			page = append(page, row)
		}
	}
	return page, s.historyErr
}
func (s *reviewedInstallStore) ListAvailableSolutionTargets(ctx context.Context, q AvailableSolutionQuery) ([]*AvailableSolutionTarget, error) {
	return (availableInstallationStore{targets: s.targets}).ListAvailableSolutionTargets(ctx, q)
}
func (s *reviewedInstallStore) GetSolutionHostBindingForUpdate(_ context.Context, id string) (*SolutionHostBindingRecord, error) {
	return s.records[id], nil
}
func (s *reviewedInstallStore) SolutionInstallationPlan(context.Context, string, string) (SolutionInstallationPlan, error) {
	return s.plan, nil
}
func (*reviewedInstallStore) EnqueueCanonicalInstallationStep(context.Context, domain.Installation, bool) (string, error) {
	panic("pure review proof must not claim SQL queue execution")
}

func reviewedInstallFixture(t *testing.T, dependencies bool) (*Service, *reviewedInstallStore, *memstore.Store, authority.Person, string) {
	t.Helper()
	ctx := context.Background()
	org, actor, targetID := NewIDString(), NewIDString(), NewIDString()
	owner := memstore.New()
	owner.PutOrganization(domain.Organization{ID: org, Name: "Example"})
	owner.PutPerson(domain.Person{ID: actor, Organization: org, Roles: []string{"admin"}})
	module := domain.Module{Name: "example", Principal: "solution:example", Kind: domain.KindSolution, Generation: 1, InstallationRole: domain.SolutionRole, Roles: map[string][]*basev1.WorkScopeV1{domain.SolutionRole: nil}}
	if dependencies {
		module.EdgeDependencies = []domain.EdgeDependency{{Module: "module:records", Presence: "required"}, {Module: "module:optional", Presence: "optional"}}
	}
	require.NoError(t, owner.Write(ctx, func(tx authority.Tx) error {
		if err := tx.PutModule(module); err != nil {
			return err
		}
		return tx.PutModule(domain.Module{Name: "records-route", Principal: "module:records", Kind: domain.KindModule, Generation: 3, InstallationRole: "none"})
	}))
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	core, err := authority.New(owner, authority.Config{Issuer: "test.example", KeyID: "key", Signer: private, Keys: staticKeys{"key": public}, Replay: workcontext.NewMemoryReplayStore()})
	require.NoError(t, err)
	host := &reviewedInstallStore{targets: []*AvailableSolutionTarget{
		{TargetID: targetID, BindingID: "example-binding", RouteAlias: "example", Kind: "solution", AppliedGeneration: 1,
			ReleasePublisher: "acme.example", ReleaseName: "example", ReleaseVersion: "1.0.0"},
		{TargetID: NewIDString(), BindingID: "records-binding", RouteAlias: "records-route", Kind: "module", AppliedGeneration: 3,
			ReleasePublisher: "acme.example", ReleaseName: "records", ReleaseVersion: "1.0.0"},
	}, records: map[string]*SolutionHostBindingRecord{}}
	registry := ModulePrincipalRegistry{}
	for i, target := range host.targets {
		principal := []string{"solution:example", "module:records"}[i]
		registry[ModulePrincipalID(principal)] = ModulePrincipalGrant{Prefix: principal, PresenceBinding: target.BindingID, PresenceGeneration: target.AppliedGeneration}
		host.records[target.BindingID] = &SolutionHostBindingRecord{BindingID: target.BindingID, Applied: &SolutionHostBindingApplied{SolutionHostBindingGeneration: SolutionHostBindingGeneration{Generation: target.AppliedGeneration, Digest: "digest-" + principal}, Release: "acme.example/example@1.0.0"}}
	}
	s := &Service{store: host, authorityCore: &authorityCoreState{core: core}}
	s.SetModulePrincipals(registry)
	return s, host, owner, authority.Person{ID: actor, Organization: org}, targetID
}

func TestReviewedSolutionAPIKeepsOriginalApprovalAcrossPendingAndActiveReplay(t *testing.T) {
	s, host, _, caller, target := reviewedInstallFixture(t, false)
	ctx := context.Background()
	review, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
	require.NoError(t, err)
	require.Equal(t, domain.SolutionRole, review.InstallationRole)
	require.NotEqual(t, review.TargetId, review.Approval.TargetId)
	acknowledged := false
	s.SetAuthorityInstallStep(func(ctx context.Context, inst domain.Installation) error {
		if plan, ok := SolutionInstallationPlanFromContext(ctx); ok {
			plan.InstallationID, plan.Revision, plan.Receipt = inst.ID, inst.Revision, inst.Consent
			host.plan = plan
		}
		if !acknowledged {
			return errors.New("receiver has not acknowledged")
		}
		return nil
	})
	pending, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.ErrorContains(t, err, "receiver has not acknowledged")
	require.Equal(t, domain.Pending, pending.Status)
	require.True(t, proto.Equal(review, host.plan.Review))
	changed := proto.Clone(review).(*gen.ReviewedSolutionInstall)
	changed.DeliveryDigest = "another-review"
	_, err = s.InstallReviewedSolution(ctx, caller, caller.Organization, changed, InstallAccess{})
	require.ErrorContains(t, err, "different original review")
	acknowledged = true
	active, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.NoError(t, err)
	require.Equal(t, domain.Active, active.Status)
	require.Equal(t, pending.Consent, active.Consent)
	require.Equal(t, pending.Revision, active.Revision)
	replayed, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.NoError(t, err)
	require.Equal(t, active, replayed)
}

func TestReviewedSolutionAPIRefusesTamperingOrStaleDeliveryBeforeAnyStep(t *testing.T) {
	for _, change := range []string{"machine role", "target", "digest", "actor", "module scope", "module approval", "delivery"} {
		t.Run(change, func(t *testing.T) {
			s, host, _, caller, target := reviewedInstallFixture(t, true)
			ctx := context.Background()
			review, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
			require.NoError(t, err)
			require.Len(t, review.Modules, 2)
			var module *gen.ReviewedSupportingModule
			for _, m := range review.Modules {
				if m.Required {
					module = m
				} else {
					require.Empty(t, m.Scope)
					require.Empty(t, m.TargetId)
				}
			}
			require.NotNil(t, module)
			require.Equal(t, "none", module.InstallationRole)
			require.JSONEq(t, `{"capabilities":true}`, module.Scope)
			switch change {
			case "machine role":
				review.InstallationRole = "admin"
			case "target":
				review.TargetId = NewIDString()
			case "digest":
				review.Approval.Digest = "changed"
			case "actor":
				review.ActorId = NewIDString()
			case "module scope":
				module.Scope = `{"capabilities":false}`
			case "module approval":
				module.Approval.OperationId = NewIDString()
			case "delivery":
				host.records["records-binding"].Applied.Digest = "redelivered"
			}
			calls := 0
			s.SetAuthorityInstallStep(func(context.Context, domain.Installation) error { calls++; return nil })
			_, err = s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
			require.Error(t, err)
			require.Zero(t, calls)
		})
	}
}

func TestGrantInstallationRolesPreflightsMachineRoleBeforeApplyingBatch(t *testing.T) {
	s, _, store, caller, _ := reviewedInstallFixture(t, false)
	ctx := context.Background()
	member := NewIDString()
	store.PutPerson(domain.Person{ID: member, Organization: caller.Organization})
	require.NoError(t, store.Write(ctx, func(tx authority.Tx) error {
		m, err := tx.ModuleNamed("example")
		if err != nil {
			return err
		}
		m.Roles[domain.AdminRole] = nil
		m.Roles[domain.UserRole] = nil
		return tx.PutModule(m)
	}))
	core, err := s.AuthorityCore()
	require.NoError(t, err)
	approval, err := core.Review(ctx, caller, caller.Organization, "example")
	require.NoError(t, err)
	approval.OperationID = NewIDString()
	inst, err := core.Install(ctx, caller, caller.Organization, "example", "", "", &approval, nil)
	require.NoError(t, err)
	personGrant := authority.RoleRequest{Organization: caller.Organization, InstallationID: inst.ID, Role: domain.UserRole, PersonID: member}
	machineGrant := authority.RoleRequest{Organization: caller.Organization, InstallationID: inst.ID, Role: domain.SolutionRole, TeamID: NewIDString()}
	before, err := core.ListRoleGrants(ctx, caller, caller.Organization, inst.ID)
	require.NoError(t, err)
	require.Error(t, s.GrantInstallationRoles(ctx, caller, []authority.RoleRequest{personGrant, machineGrant}))
	after, err := core.ListRoleGrants(ctx, caller, caller.Organization, inst.ID)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NoError(t, s.GrantInstallationRoles(ctx, caller, []authority.RoleRequest{personGrant}))
}

func TestReviewedSolutionRefusesUnsignedMachineRoleAndHumanOverride(t *testing.T) {
	s, _, owner, caller, target := reviewedInstallFixture(t, false)
	ctx := context.Background()
	_, err := s.reviewSolutionInstall(ctx, caller, caller.Organization, target, NewIDString(), domain.UserRole)
	require.ErrorContains(t, err, "cannot override")
	require.NoError(t, owner.Write(ctx, func(tx authority.Tx) error {
		m, err := tx.ModuleNamed("example")
		if err != nil {
			return err
		}
		m.InstallationRole = ""
		return tx.PutModule(m)
	}))
	_, err = s.reviewSolutionInstall(ctx, caller, caller.Organization, target, NewIDString(), domain.UserRole)
	require.ErrorContains(t, err, "must declare and select")
}

func TestReviewedSolutionAPIRequiresDeclaredAuthorityWithoutChoosingRole(t *testing.T) {
	// A supporting module whose installation_role names a standing role
	// leaves the host a grant it never makes on a solution's review.
	s, _, owner, caller, target := reviewedInstallFixture(t, true)
	require.NoError(t, owner.Write(context.Background(), func(tx authority.Tx) error {
		m, err := tx.ModuleNamed("records-route")
		if err != nil {
			return err
		}
		m.InstallationRole = "reader"
		return tx.PutModule(m)
	}))
	_, err := s.ReviewSolutionInstall(context.Background(), caller, caller.Organization, target)
	require.ErrorContains(t, err, "module:records")
}

// A module declaring roles is a module page, and a module page is a module:
// installed by composition. A solution reaching one lists it in its closure
// and installs it with the solution, holding no standing authority; a module
// page that does not declare installation_role none is refused by name.
func TestAReachedModulePageIsInstalledWithTheClosure(t *testing.T) {
	for _, selector := range []string{"", "reader", domain.NoInstallationRole} {
		t.Run("installation role "+selector, func(t *testing.T) {
			s, _, owner, caller, target := reviewedInstallFixture(t, true)
			ctx := context.Background()
			require.NoError(t, owner.Write(ctx, func(tx authority.Tx) error {
				m, err := tx.ModuleNamed("records-route")
				if err != nil {
					return err
				}
				m.InstallationRole = selector
				m.Roles = map[string][]*basev1.WorkScopeV1{"user": {{ResourceKind: "records", Actions: []string{"read"}}}}
				return tx.PutModule(m)
			}))
			review, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
			if selector != domain.NoInstallationRole {
				require.ErrorContains(t, err, "module:records", "a module page holds no standing authority")
				return
			}
			require.NoError(t, err)
			i := slices.IndexFunc(review.Modules, func(m *gen.ReviewedSupportingModule) bool { return m.Principal == "module:records" })
			require.GreaterOrEqual(t, i, 0, "the reached module page is in the solution's closure")
			require.True(t, review.Modules[i].Required)
			require.Equal(t, domain.NoInstallationRole, review.Modules[i].InstallationRole)
			s.SetAuthorityInstallStep(func(context.Context, domain.Installation) error { return nil })
			inst, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
			require.NoError(t, err)
			require.Equal(t, domain.Active, inst.Status)
		})
	}
}

// Blue 2026-11-08: every solution review stopped at "annotations cannot be
// installed automatically", because annotations, model, records and tracing
// declare no installation role at all, and the review read that as a standing
// role it could not grant. A manifest that declares neither an installation
// role nor any role leaves nothing to select: the module is installed holding
// none, which is all the solution's closure asks of it.
func TestReviewedSolutionInstallsAnUndeclaredRolelessModuleHoldingNoAuthority(t *testing.T) {
	s, _, owner, caller, target := reviewedInstallFixture(t, true)
	ctx := context.Background()
	require.NoError(t, owner.Write(ctx, func(tx authority.Tx) error {
		m, err := tx.ModuleNamed("records-route")
		if err != nil {
			return err
		}
		m.InstallationRole, m.Roles = "", nil
		return tx.PutModule(m)
	}))
	review, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
	require.NoError(t, err)
	var module *gen.ReviewedSupportingModule
	for _, m := range review.Modules {
		if m.Required {
			module = m
		}
	}
	require.NotNil(t, module)
	require.Equal(t, domain.NoInstallationRole, module.InstallationRole, "the review says no standing machine access is granted")
	require.Empty(t, module.ReuseInstallationId)
	require.JSONEq(t, `{"capabilities":true}`, module.Scope)
	// The same review is what the install reconstructs: nothing changed.
	calls := 0
	s.SetAuthorityInstallStep(func(context.Context, domain.Installation) error { calls++; return nil })
	_, err = s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

// A reviewed install checks every supporting module it is about to install
// before it installs any: one the host would refuse (here, a module whose
// release the host cannot name an agent for) refuses the whole
// install with that reason, before the core records a pending attempt and
// before the install step that installs the closure runs. Nothing is left to
// resume or to uninstall.
func TestAReviewedInstallRefusedByAnyModuleLeavesNothingBehind(t *testing.T) {
	s, host, owner, caller, target := reviewedInstallFixture(t, true)
	ctx := context.Background()
	// A second supporting module, installed first in review order.
	require.NoError(t, owner.Write(ctx, func(tx authority.Tx) error {
		solution, err := tx.ModuleNamed("example")
		if err != nil {
			return err
		}
		solution.EdgeDependencies = append([]domain.EdgeDependency{{Module: "module:alpha", Presence: "required"}}, solution.EdgeDependencies...)
		if err := tx.PutModule(solution); err != nil {
			return err
		}
		return tx.PutModule(domain.Module{Name: "alpha-route", Principal: "module:alpha", Kind: domain.KindModule, Generation: 2, InstallationRole: "none"})
	}))
	alpha := &AvailableSolutionTarget{TargetID: NewIDString(), BindingID: "alpha-binding", RouteAlias: "alpha-route", Kind: "module", AppliedGeneration: 2,
		ReleasePublisher: "acme.example", ReleaseName: "alpha", ReleaseVersion: "1.0.0"}
	host.targets = append(host.targets, alpha)
	host.records[alpha.BindingID] = &SolutionHostBindingRecord{BindingID: alpha.BindingID, Applied: &SolutionHostBindingApplied{SolutionHostBindingGeneration: SolutionHostBindingGeneration{Generation: 2, Digest: "digest-module:alpha"}, Release: "acme.example/alpha@1.0.0"}}
	registry := s.ModulePrincipals()
	registry[ModulePrincipalID("module:alpha")] = ModulePrincipalGrant{Prefix: "module:alpha", PresenceBinding: alpha.BindingID, PresenceGeneration: 2}
	s.SetModulePrincipals(registry)

	review, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
	require.NoError(t, err)
	var principals []string
	for _, m := range review.Modules {
		if m.Required {
			principals = append(principals, m.Principal)
		}
	}
	require.Equal(t, []string{"module:alpha", "module:records"}, principals, "alpha is installed before records")

	// The host's projection of records names no release version, so the
	// agent its installation is made for cannot be named.
	host.targets[1].ReleaseVersion = ""

	calls := 0
	s.SetAuthorityInstallStep(func(context.Context, domain.Installation) error { calls++; return nil })
	_, err = s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.ErrorContains(t, err, "acme.example/records:")
	require.Zero(t, calls, "the step that installs the closure ran")
	core, err := s.AuthorityCore()
	require.NoError(t, err)
	all, err := core.Installations(ctx, caller, caller.Organization)
	require.NoError(t, err)
	require.Empty(t, all, "a refused install left a pending attempt")

	// Once the projection names it, the same review installs.
	host.targets[1].ReleaseVersion = "1.0.0"
	inst, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, review, InstallAccess{})
	require.NoError(t, err)
	require.Equal(t, domain.Active, inst.Status)
	require.Equal(t, 1, calls)
}

func TestFreshReviewedConsentSupersedesPendingWithoutReusingOldAttempt(t *testing.T) {
	s, host, _, caller, target := reviewedInstallFixture(t, false)
	ctx := context.Background()
	s.SetAuthorityInstallStep(func(ctx context.Context, inst domain.Installation) error {
		if plan, ok := SolutionInstallationPlanFromContext(ctx); ok {
			plan.InstallationID, plan.Revision, plan.Receipt = inst.ID, inst.Revision, inst.Consent
			host.plan = plan
		}
		return errors.New("awaiting setup")
	})
	first, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
	require.NoError(t, err)
	old, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, first, InstallAccess{})
	require.ErrorContains(t, err, "awaiting setup")
	fresh, err := s.ReviewSolutionInstall(ctx, caller, caller.Organization, target)
	require.NoError(t, err)
	require.NotEqual(t, first.Approval.OperationId, fresh.Approval.OperationId)
	require.Equal(t, old.Revision, fresh.Approval.ExpectedRevision)
	next, err := s.InstallReviewedSolution(ctx, caller, caller.Organization, fresh, InstallAccess{})
	require.ErrorContains(t, err, "awaiting setup")
	require.Equal(t, old.ID, next.ID)
	require.Greater(t, next.Revision, old.Revision)
	require.NotEqual(t, old.Consent, next.Consent)
	require.Equal(t, fresh.Approval.OperationId, host.plan.Receipt.OperationID)
	_, err = s.InstallReviewedSolution(ctx, caller, caller.Organization, first, InstallAccess{})
	require.Error(t, err, "old approval cannot acknowledge the superseding attempt")
}

func TestSingleTargetAdapterRetainsExplicitMachineConsent(t *testing.T) {
	s, host, _, caller, target := reviewedInstallFixture(t, false)
	ctx := context.Background()
	core, err := s.AuthorityCore()
	require.NoError(t, err)
	approval, err := core.Review(ctx, caller, caller.Organization, "example")
	require.NoError(t, err)
	approval.OperationID = NewIDString()
	acknowledged := false
	calls := 0
	s.SetAuthorityInstallStep(func(ctx context.Context, inst domain.Installation) error {
		calls++
		if p, ok := SolutionInstallationPlanFromContext(ctx); ok {
			p.InstallationID, p.Revision, p.Receipt = inst.ID, inst.Revision, inst.Consent
			host.plan = p
		}
		if !acknowledged {
			return errors.New("response lost before ACK")
		}
		return nil
	})
	pending, err := s.InstallAuthoritySolution(ctx, caller, caller.Organization, "example", domain.SolutionRole, "", &approval)
	require.ErrorContains(t, err, "response lost")
	require.Equal(t, target, host.plan.HostTargetID)
	require.Equal(t, domain.SolutionRole, host.plan.RequestedRole)
	require.Empty(t, host.plan.RequestedOwner)
	for _, changed := range []struct{ role, owner string }{{"", ""}, {domain.SolutionRole, caller.ID}, {"none", ""}} {
		_, err = s.InstallAuthoritySolution(ctx, caller, caller.Organization, "example", changed.role, changed.owner, &approval)
		require.Error(t, err)
	}
	require.Equal(t, 1, calls)
	acknowledged = true
	active, err := s.InstallAuthoritySolution(ctx, caller, caller.Organization, "example", domain.SolutionRole, "", &approval)
	require.NoError(t, err)
	require.Equal(t, pending.Consent, active.Consent)
	require.Equal(t, pending.Revision, active.Revision)
	_, err = s.InstallAuthoritySolution(ctx, caller, caller.Organization, "example", domain.SolutionRole, "", &approval)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
}

func TestSingleTargetAdapterCannotCreateSupportingConsent(t *testing.T) {
	s, _, _, caller, _ := reviewedInstallFixture(t, true)
	ctx := context.Background()
	core, err := s.AuthorityCore()
	require.NoError(t, err)
	a, err := core.Review(ctx, caller, caller.Organization, "example")
	require.NoError(t, err)
	a.OperationID = NewIDString()
	_, err = s.InstallAuthoritySolution(ctx, caller, caller.Organization, "example", "", "", &a)
	require.ErrorContains(t, err, "module:records")
	all, err := core.Installations(ctx, caller, caller.Organization)
	require.NoError(t, err)
	require.Empty(t, all)
}

func TestPlanFreezeClonesOnlyItsReferenceFields(t *testing.T) {
	p := SolutionInstallationPlan{Dependencies: []ModuleInstallationPrerequisite{{InstallationID: "original"}}, Review: &gen.ReviewedSolutionInstall{Modules: []*gen.ReviewedSupportingModule{{Principal: "original"}}}}
	ctx := WithSolutionInstallationPlan(context.Background(), p)
	p.Dependencies[0].InstallationID = "changed"
	p.Review.Modules[0].Principal = "changed"
	frozen, ok := SolutionInstallationPlanFromContext(ctx)
	require.True(t, ok)
	require.Equal(t, "original", frozen.Dependencies[0].InstallationID)
	require.Equal(t, "original", frozen.Review.Modules[0].Principal)
	empty, _ := SolutionInstallationPlanFromContext(WithSolutionInstallationPlan(context.Background(), SolutionInstallationPlan{}))
	require.Nil(t, empty.Dependencies)
	require.Nil(t, empty.Review)
}

func TestCombinedReviewUsesExactTargetHistoryAcrossPages(t *testing.T) {
	s, host, _, caller, target := reviewedInstallFixture(t, true)
	moduleTarget := host.targets[1].TargetID
	for i := 0; i < 503; i++ {
		row := &gen.Installation{Id: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), OrgId: caller.Organization,
			TargetId: "another-target", Revision: 999, Status: gen.InstallationStatus_INSTALLATION_STATUS_REVOKED}
		if i == 0 {
			row.TargetId, row.Revision = moduleTarget, 3
		}
		if i == 501 {
			row.TargetId, row.Revision = moduleTarget, 17
		}
		host.history = append(host.history, &gen.InstallationSummary{Installation: row})
	}
	review, err := s.ReviewSolutionInstall(context.Background(), caller, caller.Organization, target)
	require.NoError(t, err)
	for _, module := range review.Modules {
		if module.Required {
			require.Equal(t, uint64(17), module.Approval.ExpectedRevision)
			require.Empty(t, module.ReuseInstallationId)
		}
	}
	host.historyErr = errors.New("history unavailable")
	_, err = s.ReviewSolutionInstall(context.Background(), caller, caller.Organization, target)
	require.ErrorContains(t, err, "history unavailable")
}

// The core computes the closure of a target (ReviewedOffer.Closure); the
// host's walker is what the review installs by. On the fixtures the two name
// the same supporting modules, and a disagreement is named rather than hidden.
func TestReviewClosureAgreesWithTheCore(t *testing.T) {
	s, _, _, caller, _ := reviewedInstallFixture(t, true)
	core, err := s.AuthorityCore()
	require.NoError(t, err)
	offer, err := core.ReviewOffer(context.Background(), caller, caller.Organization, "example")
	require.NoError(t, err)
	require.Equal(t, []string{"records-route"}, offer.Closure, "the core names the required module by name; the optional edge is answered apart")
	require.Equal(t, []string{"module:optional"}, offer.OptionalEdges)
	dependencies, err := SolutionInstallationDependencies(offer)
	require.NoError(t, err)
	require.Empty(t, closureDisagreement(offer, dependencies))
	// A walker that found one module more is a disagreement, said by name.
	extra := append(slices.Clone(dependencies), SolutionDependency{Principal: "module:records", Required: true, Delivered: true})
	require.Contains(t, closureDisagreement(offer, extra), "records-route")
}

func TestReviewedSolutionLegacyGraphOmissionKeepsEveryConsentCheck(t *testing.T) {
	s, _, _, caller, target := reviewedInstallFixture(t, true)
	review, err := s.ReviewSolutionInstall(t.Context(), caller, caller.Organization, target)
	require.NoError(t, err)
	require.NotEmpty(t, review.Principal)
	require.NotEmpty(t, review.Modules)
	review.SourceLines = &gen.SourceLines{Tests: 10}
	legacy := proto.Clone(review).(*gen.ReviewedSolutionInstall)
	legacy.Principal = ""
	legacy.SourceLines = nil
	for _, m := range legacy.Modules {
		m.ReachedFrom = nil
		m.SourceLines = nil
	}
	require.True(t, matchesReviewedInstall(review, legacy))
	legacy.Modules[0].SourceLines = &gen.SourceLines{Tests: 999}
	require.False(t, matchesReviewedInstall(review, legacy))
	legacy.Modules[0].SourceLines = nil
	legacy.Modules[0].Principal = "other"
	require.False(t, matchesReviewedInstall(review, legacy))
}
