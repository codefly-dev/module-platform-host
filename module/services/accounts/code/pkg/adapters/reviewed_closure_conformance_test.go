package adapters

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"accounts/fixtures"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	modulecontract "github.com/codefly-dev/core/contracts/module"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// installFaults is the harness's store with two seams: the next install of a
// named target fails once, as a store failing part-way through a closure's
// convergence does, and the next team membership added fails once. Every
// other call is the store's own.
type installFaults struct {
	*infra.PostgresStore
	mu      sync.Mutex
	next    map[string]error
	member  error
	blocked map[string]bool
	// widen is the membership seam's pause (host_interface_membership_seam_test.go).
	widen func()
}

func TestCompositionFaultEndsWithItsSubtest(t *testing.T) {
	f := &installFaults{}
	f.blockComposition(t, "shared")
	t.Run("hold back a review", func(t *testing.T) {
		f.blockComposition(t, "shared", "first", "second")
		require.True(t, f.blocked["first"])
		require.True(t, f.blocked["second"])
	})
	require.Equal(t, map[string]bool{"shared": true}, f.blocked)
}

// blockComposition holds back composition installs for the lifetime of t
// or until explicitly released. Every delivery retries missing installations
// across all organizations, so a completed case must release its own faults
// while preserving those required by the enclosing fixture.
func (f *installFaults) blockComposition(t *testing.T, modules ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blocked == nil {
		f.blocked = map[string]bool{}
	}
	var added []string
	for _, m := range modules {
		if !f.blocked[m] {
			f.blocked[m] = true
			added = append(added, m)
		}
	}
	t.Cleanup(func() { f.unblockComposition(added...) })
}

func (f *installFaults) unblockComposition(modules ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range modules {
		delete(f.blocked, m)
	}
}

// failNextMember fails the next team membership added, once.
func (f *installFaults) failNextMember(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.member = err
}

func (f *installFaults) AddTeamMember(ctx context.Context, teamID, userID, role string) error {
	f.mu.Lock()
	err := f.member
	f.member = nil
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if err := f.PostgresStore.AddTeamMember(ctx, teamID, userID, role); err != nil {
		return err
	}
	f.pauseMembershipChange()
	return nil
}

func (f *installFaults) failOnce(targetID string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.next == nil {
		f.next = map[string]error{}
	}
	f.next[targetID] = err
}

func (f *installFaults) InstallSolution(ctx context.Context, p *business.InstallSolutionParams) (*gen.Installation, error) {
	f.mu.Lock()
	if p.ByComposition && f.blocked[p.RouteAlias] {
		f.mu.Unlock()
		return nil, fmt.Errorf("composition of %s is held back by the harness", p.RouteAlias)
	}
	err, armed := f.next[p.TargetID]
	delete(f.next, p.TargetID)
	f.mu.Unlock()
	if armed {
		return nil, err
	}
	return f.PostgresStore.InstallSolution(ctx, p)
}

// reviewedClosureHarness is what the reviewed-closure cases use of the
// conformance harness.
type reviewedClosureHarness struct {
	ctx         context.Context
	conn        grpc.ClientConnInterface
	signer      *solutionhost.InMemorySigner
	svc         *business.Service
	store       *infra.PostgresStore
	faults      *installFaults
	core        *authority.Service
	pagePayload *solutionhost.FrontendPayload
	// edgeCredential is the module edge's workload credential, the one actor
	// a page is named with; moduleCredential is a module's.
	edgeCredential, moduleCredential string
}

// review reviews target at org as caller, by its delivered name.
func (h reviewedClosureHarness) review(t *testing.T, caller authority.Person, target string) (*gen.ReviewedSolutionInstall, error) {
	t.Helper()
	resolved, err := h.svc.ResolveInstallationPrincipal(h.ctx, caller.Organization, target)
	require.NoError(t, err)
	return h.svc.ReviewSolutionInstall(h.ctx, caller, caller.Organization, resolved.TargetID)
}

// moduleInstallation is accounts' own installation of a module at org, nil
// when there is none.
func (h reviewedClosureHarness) moduleInstallation(t *testing.T, org, module string) *gen.Installation {
	t.Helper()
	resolved, err := h.svc.ResolveInstallationPrincipal(h.ctx, org, module)
	require.NoError(t, err)
	rows, _, err := h.svc.ListOrganizationInstallations(h.ctx, org, "", 500)
	require.NoError(t, err)
	for _, row := range rows {
		if inst := row.Summary.GetInstallation(); inst.GetTargetId() == resolved.TargetID && inst.GetStatus() == gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE {
			return inst
		}
	}
	return nil
}

// coreInstallation is the core's installation of target at org, if any.
func (h reviewedClosureHarness) coreInstallation(t *testing.T, caller authority.Person, target string) (domain.Installation, bool) {
	t.Helper()
	all, err := h.core.Installations(h.ctx, caller, caller.Organization)
	require.NoError(t, err)
	for _, inst := range all {
		if inst.Target == target {
			return inst, true
		}
	}
	return domain.Installation{}, false
}

func requiredPrincipals(review *gen.ReviewedSolutionInstall) []string {
	var out []string
	for _, m := range review.GetModules() {
		if m.GetRequired() {
			out = append(out, m.GetPrincipal())
		}
	}
	return out
}

// testReviewedClosures holds the reviewed install to the core's closure, its
// check-first refusal and its resumption, and the fixture to the same path.
func testReviewedClosures(t *testing.T, h reviewedClosureHarness) {
	alex := authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}
	// A module page, a roleless module that binds it, and solutions that
	// reach the page by their own edge and through that module's binding.
	const page, support = "conformance-closure-page", "conformance-closure-support"
	entry := wireScope(page+".entry", "read")
	deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: page, ceilings: []*authorityv1.WorkScopeV1{entry}, installationRole: domain.NoInstallationRole,
		page:  &solutionhost.Frontend{Title: "Closure page", ExposedModule: "./Page", HostContract: 1, Payload: h.pagePayload},
		roles: map[string][]*authorityv1.WorkScopeV1{"admin": {entry}, "user": {entry}}})
	deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: support, installationRole: domain.NoInstallationRole,
		ceilings: []*authorityv1.WorkScopeV1{wireScope(support+".item", "read")},
		bindings: []solutionhost.AuthorityBinding{{ID: "page", Audience: page, Operations: map[string][]string{"invoke": {page + ".entry:read"}}}}})
	reaching := func(alias string, edges ...string) conformanceSolution {
		note := wireScope(alias+".note", "read")
		s := conformanceSolution{alias: alias, generation: 1, ceilings: []*authorityv1.WorkScopeV1{note},
			roles: map[string][]*authorityv1.WorkScopeV1{"admin": {note}, "user": {note}}}
		for _, edge := range edges {
			s.edges = append(s.edges, modulecontract.EdgeDependency{Module: edge, Presence: "required"})
		}
		return s
	}
	reachingSolution := func(alias string, edges ...string) {
		deliverSolution(t, h.ctx, h.conn, h.signer, reaching(alias, edges...))
	}

	// D1, D3: every module a solution reaches is in its closure, a module page
	// included: it is installed by composition with the solution, holding no
	// standing authority, and a second solution reaching it reuses it.
	t.Run("a solution reaching a module page installs it with its closure, by composition", func(t *testing.T) {
		const before, after = "conformance-closure-before", "conformance-closure-after"
		reachingSolution(before, support, page)
		reachingSolution(after, support, page)
		review, err := h.review(t, alex, before)
		require.NoError(t, err)
		require.Equal(t, []string{page, support}, requiredPrincipals(review), "the review lists every module the solution reaches, the page included")
		inst, err := h.svc.InstallReviewedSolution(h.ctx, alex, fixtureOrganization, review, business.InstallAccess{})
		require.NoError(t, err)
		require.Equal(t, domain.Active, inst.Status)
		pageInst, held := h.coreInstallation(t, alex, page)
		require.True(t, held, "the module page is installed with the solution's closure")
		require.Equal(t, domain.Active, pageInst.Status)
		require.Empty(t, pageInst.InstalledBy, "by composition: the host's own record, holding no standing authority")
		require.Equal(t, authority.StablePrincipalID(pageInst.Organization, pageInst.Target), pageInst.PrincipalID, "owning its page's data (RBAC-1)")
		_, err = installConformanceSolution(h.ctx, h.svc, h.core, page, "", conformanceAlex)
		code, _ := domain.CodeOf(err)
		require.Equal(t, domain.Denied, code, "a module page is never installed again through a review; its installation is held by composition: %v", err)
		require.ErrorContains(t, err, "already installed")

		review, err = h.review(t, alex, after)
		require.NoError(t, err)
		require.Equal(t, []string{page, support}, requiredPrincipals(review))
		for _, m := range review.GetModules() {
			require.NotEmpty(t, m.GetReuseInstallationId(), "%s, installed by the first solution, is reused", m.GetPrincipal())
		}
		inst, err = h.svc.InstallReviewedSolution(h.ctx, alex, fixtureOrganization, review, business.InstallAccess{})
		require.NoError(t, err)
		require.Equal(t, domain.Active, inst.Status)
	})

	// D2: a convergence failing part-way resumes from the same review, by
	// the original operation's replay and by RetryInstallation; what an
	// earlier attempt installed is reused, never installed twice.
	t.Run("a convergence failing part-way resumes from the same review", func(t *testing.T) {
		const solution = "conformance-closure-resume"
		modules := []string{"conformance-resume-a", "conformance-resume-b", "conformance-resume-c", "conformance-resume-d"}
		// Composition has not installed them: the closure does.
		h.faults.blockComposition(t, modules...)
		for _, m := range modules {
			deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: m, installationRole: domain.NoInstallationRole})
		}
		reachingSolution(solution, modules...)
		review, err := h.review(t, alex, solution)
		require.NoError(t, err)
		require.Equal(t, modules, requiredPrincipals(review))
		targetOf := func(module string) string {
			resolved, err := h.svc.ResolveInstallationPrincipal(h.ctx, fixtureOrganization, module)
			require.NoError(t, err)
			return resolved.TargetID
		}
		lost := errors.New("the store lost the connection")
		h.faults.failOnce(targetOf(modules[2]), lost)
		pending, err := h.svc.InstallReviewedSolution(h.ctx, alex, fixtureOrganization, review, business.InstallAccess{})
		require.ErrorContains(t, err, lost.Error())
		require.Equal(t, domain.Pending, pending.Status)
		first := map[string]*gen.Installation{}
		for i, m := range modules {
			installed := h.moduleInstallation(t, fixtureOrganization, m)
			require.Equal(t, i < 2, installed != nil, "after two of four modules, %s installed: %v", m, installed != nil)
			first[m] = installed
		}
		// A fresh review reads the pending attempt's installed modules as
		// reused, and is not refused.
		fresh, err := h.review(t, alex, solution)
		require.NoError(t, err)
		require.Equal(t, first[modules[0]].GetId(), fresh.GetModules()[0].GetReuseInstallationId())

		// The original operation's replay installs the third and fails on
		// the fourth; RetryInstallation then finishes the same attempt.
		h.faults.failOnce(targetOf(modules[3]), lost)
		resumed, err := h.svc.InstallReviewedSolution(h.ctx, alex, fixtureOrganization, review, business.InstallAccess{})
		require.ErrorContains(t, err, lost.Error())
		require.Equal(t, pending.ID, resumed.ID)
		require.Equal(t, pending.Revision, resumed.Revision, "the replay is the same attempt")
		require.NotNil(t, h.moduleInstallation(t, fixtureOrganization, modules[2]))
		require.Nil(t, h.moduleInstallation(t, fixtureOrganization, modules[3]))
		_, err = h.svc.RetryInstallation(h.ctx, conformanceAlex, fixtureOrganization, pending.ID)
		require.NoError(t, err)
		active, held := h.coreInstallation(t, alex, solution)
		require.True(t, held)
		require.Equal(t, domain.Active, active.Status)
		require.Equal(t, review.GetApproval().GetOperationId(), active.Consent.OperationID, "the installation activated on the original review")
		for _, m := range modules[:2] {
			now := h.moduleInstallation(t, fixtureOrganization, m)
			require.Equal(t, first[m].GetId(), now.GetId(), "%s was installed again", m)
			require.Equal(t, first[m].GetRevision(), now.GetRevision(), "%s moved its revision on resume", m)
		}
		plan, err := h.store.SolutionInstallationPlan(h.ctx, fixtureOrganization, active.ID)
		require.NoError(t, err)
		require.Len(t, plan.Dependencies, 4)
	})

	// P2: a fixture row for a solution installs through its review, with the
	// row's owner as the actor, and one for a module page by composition; each
	// grants its role to its teams.
	// The order of the rows does not matter: one organization lists the
	// solution before the module page it reaches, the other after.
	t.Run("fixture rows for a solution and a module page converge in either order", func(t *testing.T) {
		const solution = "conformance-closure-fixture"
		reachingSolution(solution, support, page)
		dir := t.TempDir()
		path := filepath.Join(dir, "closure-fixture.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`users:
  - {id: 00000000-0000-7000-8000-0000000001f1, email: owner@north.example.test, name: North Owner, role: member, provider: email, provider_id: fixture-north-owner}
  - {id: 00000000-0000-7000-8000-0000000001f2, email: member@north.example.test, name: North Member, role: member, provider: email, provider_id: fixture-north-member}
  - {id: 00000000-0000-7000-8000-0000000001f3, email: owner@south.example.test, name: South Owner, role: member, provider: email, provider_id: fixture-south-owner}
  - {id: 00000000-0000-7000-8000-0000000001f4, email: member@south.example.test, name: South Member, role: member, provider: email, provider_id: fixture-south-member}
organizations:
  - {id: 00000000-0000-7000-8000-0000000001c1, name: Example North, owner: owner@north.example.test, members: [{email: member@north.example.test, role: member}]}
  - {id: 00000000-0000-7000-8000-0000000001c2, name: Example South, owner: owner@south.example.test, members: [{email: member@south.example.test, role: member}]}
teams:
  - {name: Readers, org: Example North, members: [member@north.example.test]}
  - {name: Readers, org: Example South, members: [member@south.example.test]}
installations:
  - {org: Example North, target: `+solution+`, role: user, owner: owner@north.example.test, teams: [Readers]}
  - {org: Example North, target: `+page+`, role: user, owner: owner@north.example.test, teams: [Readers]}
  - {org: Example South, target: `+page+`, role: user, owner: owner@south.example.test, teams: [Readers]}
  - {org: Example South, target: `+solution+`, role: user, owner: owner@south.example.test, teams: [Readers]}
`), 0o600))
		t.Setenv("DEV_FIXTURE_PATH", path)
		// The organizations seeded here get no composition install of the
		// supporting module: the solution's review installs it.
		h.faults.blockComposition(t, support)
		installations, err := fixtures.SeedWithInstallations(h.ctx, h.svc, "closure-fixture")
		require.NoError(t, err)
		// The first pass loses the first solution's supporting module: that
		// row stays pending and every other row converges, in either order.
		// The next pass resumes the pending attempt from its own review.
		resolved, err := h.svc.ResolveInstallationPrincipal(h.ctx, "00000000-0000-7000-8000-0000000001c1", support)
		require.NoError(t, err)
		lost := errors.New("the store lost the connection")
		h.faults.failOnce(resolved.TargetID, lost)
		err = installations.Converge(h.ctx)
		require.ErrorContains(t, err, lost.Error())
		require.ErrorContains(t, err, `"`+solution+`" at "Example North"`)
		north := authority.Person{ID: "00000000-0000-7000-8000-0000000001f1", Organization: "00000000-0000-7000-8000-0000000001c1"}
		pending, held := h.coreInstallation(t, north, solution)
		require.True(t, held)
		require.Equal(t, domain.Pending, pending.Status)
		require.NoError(t, installations.Converge(h.ctx), "the pending row resumes")
		resumed, _ := h.coreInstallation(t, north, solution)
		require.Equal(t, domain.Active, resumed.Status)
		require.Equal(t, pending.Consent.OperationID, resumed.Consent.OperationID, "the pending attempt was resumed, not superseded")

		orgs := map[string]string{"00000000-0000-7000-8000-0000000001c1": "00000000-0000-7000-8000-0000000001f1", "00000000-0000-7000-8000-0000000001c2": "00000000-0000-7000-8000-0000000001f3"}
		revisions := map[string]uint64{}
		for org, owner := range orgs {
			caller := authority.Person{ID: owner, Organization: org}
			team := teamNamed(t, h.ctx, h.svc, org, "Readers")
			for _, target := range []string{solution, page} {
				inst, held := h.coreInstallation(t, caller, target)
				require.True(t, held, "%s is not installed at %s", target, org)
				require.Equal(t, domain.Active, inst.Status, "%s at %s", target, org)
				if target == solution {
					require.Equal(t, owner, inst.InstalledBy, "the row's owner installed %s", target)
				} else {
					require.Empty(t, inst.InstalledBy, "the module page is installed by composition")
					require.Equal(t, authority.StablePrincipalID(org, target), inst.PrincipalID, "owning its page's data (RBAC-1)")
				}
				grants, err := h.core.ListRoleGrants(h.ctx, caller, org, inst.ID)
				require.NoError(t, err)
				require.Contains(t, grants, domain.RoleGrant{InstallationID: inst.ID, Role: "user", TeamID: team}, "the team holds the row's role on %s", target)
				revisions[org+target] = inst.Revision
			}
			require.NotNil(t, h.moduleInstallation(t, org, support), "the solution's review installed its roleless module at %s", org)
		}

		// A second pass, and a restart's fresh pass over the same rows, are
		// no-ops: nothing is installed again, no revision moves, and no grant
		// is written or journalled again.
		granted := h.journalled(t, "saas.authority.role_granted", maps.Keys(orgs))
		require.NoError(t, installations.Converge(h.ctx))
		restarted, err := fixtures.SeedWithInstallations(h.ctx, h.svc, "closure-fixture")
		require.NoError(t, err)
		require.NoError(t, restarted.Converge(h.ctx))
		for org, owner := range orgs {
			caller := authority.Person{ID: owner, Organization: org}
			for _, target := range []string{solution, page} {
				inst, _ := h.coreInstallation(t, caller, target)
				require.Equal(t, revisions[org+target], inst.Revision, "a repeated pass moved %s at %s", target, org)
			}
		}
		require.Equal(t, granted, h.journalled(t, "saas.authority.role_granted", maps.Keys(orgs)), "a restart's pass journalled grants the rows already hold")
	})

	// F1: a fixture row's pending attempt whose target a delivery moved past
	// cannot be resumed from its review (the core refuses the generation on
	// every replay); the next pass reviews it afresh as the row's owner,
	// which supersedes the attempt, and converges. Until then the catalogue
	// does not read the pending target as installed.
	t.Run("a pending fixture attempt whose target is redelivered converges on the next pass", func(t *testing.T) {
		const solution, support = "conformance-closure-redelivered", "conformance-redelivered-support"
		const org, owner = "00000000-0000-7000-8000-0000000001c3", "00000000-0000-7000-8000-0000000001f5"
		h.faults.blockComposition(t, support)
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: support, installationRole: domain.NoInstallationRole})
		delivered := reaching(solution, support)
		deliverSolution(t, h.ctx, h.conn, h.signer, delivered)
		path := filepath.Join(t.TempDir(), "redelivery-fixture.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`users:
  - {id: `+owner+`, email: owner@east.example.test, name: East Owner, role: member, provider: email, provider_id: fixture-east-owner}
  - {id: 00000000-0000-7000-8000-0000000001f6, email: member@east.example.test, name: East Member, role: member, provider: email, provider_id: fixture-east-member}
organizations:
  - {id: `+org+`, name: Example East, owner: owner@east.example.test, members: [{email: member@east.example.test, role: member}]}
teams:
  - {name: Readers, org: Example East, members: [member@east.example.test]}
installations:
  - {org: Example East, target: `+solution+`, role: user, owner: owner@east.example.test, teams: [Readers]}
`), 0o600))
		t.Setenv("DEV_FIXTURE_PATH", path)
		installations, err := fixtures.SeedWithInstallations(h.ctx, h.svc, "redelivery-fixture")
		require.NoError(t, err)
		resolved, err := h.svc.ResolveInstallationPrincipal(h.ctx, org, support)
		require.NoError(t, err)
		lost := errors.New("the store lost the connection")
		h.faults.failOnce(resolved.TargetID, lost)
		require.ErrorContains(t, installations.Converge(h.ctx), lost.Error())
		east := authority.Person{ID: owner, Organization: org}
		pending, held := h.coreInstallation(t, east, solution)
		require.True(t, held)
		require.Equal(t, domain.Pending, pending.Status)
		require.Equal(t, uint64(1), pending.Consent.Generation)
		installedInCatalogue := func() bool {
			available, _, err := h.svc.ListAvailableSolutions(h.ctx, org, "", 500)
			require.NoError(t, err)
			for _, entry := range available {
				if entry.RouteAlias == solution {
					return entry.Active
				}
			}
			t.Fatalf("%s is not offered at %s", solution, org)
			return false
		}
		require.False(t, installedInCatalogue(), "the catalogue reads a pending attempt as installed")

		// The delivery moves the solution to generation 2 under the pending
		// attempt, as a boot's second delivery does.
		delivered.generation = 2
		deliverSolution(t, h.ctx, h.conn, h.signer, delivered)
		require.NoError(t, installations.Converge(h.ctx), "the pending row is replayed from a review the delivery moved past")
		active, _ := h.coreInstallation(t, east, solution)
		require.Equal(t, domain.Active, active.Status)
		require.Equal(t, pending.ID, active.ID)
		require.Equal(t, uint64(2), active.Consent.Generation, "the installation approves the delivered generation")
		require.NotEqual(t, pending.Consent.OperationID, active.Consent.OperationID, "the owner's fresh review superseded the stale attempt")
		require.Equal(t, owner, active.InstalledBy)
		grants, err := h.core.ListRoleGrants(h.ctx, east, org, active.ID)
		require.NoError(t, err)
		require.Contains(t, grants, domain.RoleGrant{InstallationID: active.ID, Role: "user", TeamID: teamNamed(t, h.ctx, h.svc, org, "Readers")})
		require.NotNil(t, h.moduleInstallation(t, org, support), "the supporting module is installed")
		require.True(t, installedInCatalogue(), "the catalogue reads the active installation as installed")
	})
}

// journalled counts the audit records of event at any of orgs.
func (h reviewedClosureHarness) journalled(t *testing.T, event string, orgs iter.Seq[string]) int {
	t.Helper()
	var count int
	require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE event_type = $1 AND payload->>'organization' = ANY($2::text[])`,
			event, slices.Collect(orgs)).Scan(&count)
	}))
	return count
}
