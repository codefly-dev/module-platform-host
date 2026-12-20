package adapters

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"accounts/internal/deliverytest"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// testModulesInstalledByComposition holds the host to installing every
// composed module in every organization itself, holding no standing
// authority: at delivery, for a new organization, and on a restart, never
// twice; a module page so installed has no access until set up; a withdrawal
// revokes every installation.
func testModulesInstalledByComposition(t *testing.T, h reviewedClosureHarness) {
	orgs := []string{fixtureOrganization, globexOrganization}
	installed := func(org, module string) *gen.Installation {
		t.Helper()
		inst, err := h.svc.ActiveOrPendingModuleInstallation(h.ctx, org, module)
		require.NoError(t, err)
		return inst
	}

	t.Run("delivery installs a module in every existing organization", func(t *testing.T) {
		const module = "conformance-composed"
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: module, ceilings: []*authorityv1.WorkScopeV1{wireScope(module+".item", "read")}})
		for _, org := range orgs {
			inst := installed(org, module)
			require.NotNil(t, inst, "%s is installed at %s by its delivery", module, org)
			held, err := h.svc.ReadHostInstallation(h.ctx, org, inst.GetId())
			require.NoError(t, err)
			require.Empty(t, held.Role, "holding no standing authority")
		}
		// A member's navigation names it among the composed installations and
		// never among the held ones: nobody holds a role on it.
		sess, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(h.ctx, &sessionv1.SignInRequest{FixtureToken: "fixture-alex"})
		require.NoError(t, err)
		alex := metadata.AppendToOutgoingContext(h.ctx, "authorization", "Bearer "+sess.GetBearer())
		listed, err := installationv1.NewInstallationServiceClient(h.conn).ListHeld(alex, &installationv1.ListHeldRequest{OrganizationId: fixtureOrganization})
		require.NoError(t, err)
		want := installed(fixtureOrganization, module).GetId()
		i := slices.IndexFunc(listed.GetComposed(), func(c *installationv1.Installation) bool { return c.GetTarget() == module })
		require.GreaterOrEqual(t, i, 0, "%s is named among the composed installations: %v", module, listed.GetComposed())
		require.Equal(t, want, listed.GetComposed()[i].GetId())
		require.Empty(t, listed.GetComposed()[i].GetPrincipalId(), "a composed installation is named, and nothing more")
		require.True(t, slices.IsSortedFunc(listed.GetComposed(), func(a, b *installationv1.Installation) int { return strings.Compare(a.GetId(), b.GetId()) }), "sorted by installation id")
		for _, held := range listed.GetInstallations() {
			require.NotEqual(t, module, held.GetInstallation().GetTarget(), "nobody holds a role on a module that declares none")
		}
	})

	t.Run("a new organization gets every composed module", func(t *testing.T) {
		const org = "00000000-0000-7000-8000-0000000002c1"
		// Its owner belongs to no other organization, so nobody else's session
		// changes organization.
		const newcomer = "00000000-0000-7000-8000-0000000000e3"
		_, err := h.svc.CreateFixtureOrganization(h.ctx, newcomer, &gen.CreateOrganizationRequest{Name: "Composition New"}, org)
		require.NoError(t, err)
		for _, module := range []string{"conformance-composed", "documents", "org-directory"} {
			require.NotNil(t, installed(org, module), "%s is installed in the new organization", module)
		}
	})

	t.Run("a restart installs what is missing and nothing twice", func(t *testing.T) {
		const module = "conformance-composed-restart"
		h.faults.blockComposition(t, module)
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: module, ceilings: []*authorityv1.WorkScopeV1{wireScope(module+".item", "read")}})
		for _, org := range orgs {
			require.Nil(t, installed(org, module), "held back at %s", org)
		}
		h.faults.unblockComposition(module)
		// The pass a start and every delivery run; what other cases hold back
		// is reported, this module is not.
		pass := func() {
			if err := h.svc.KeepAuthorityCoreCurrent(h.ctx); err != nil {
				require.NotContains(t, err.Error(), module)
			}
		}
		pass()
		first := map[string]*gen.Installation{}
		for _, org := range orgs {
			first[org] = installed(org, module)
			require.NotNil(t, first[org], "what is missing at %s is installed", org)
		}
		pass()
		for _, org := range orgs {
			still := installed(org, module)
			require.Equal(t, first[org].GetId(), still.GetId(), "nothing is installed twice")
			require.Equal(t, first[org].GetRevision(), still.GetRevision(), "nor consented to again")
		}
	})

	t.Run("a composition install is recorded as the system's", func(t *testing.T) {
		inst := installed(fixtureOrganization, "conformance-composed")
		events, _, _, err := h.svc.QueryAuditLog(h.ctx, business.AuditQuery{OrgID: fixtureOrganization, EventType: string(business.EventInstallationCreated), PageSize: 500})
		require.NoError(t, err)
		i := slices.IndexFunc(events, func(e business.AuditEntry) bool { return e.ResourceID == inst.GetId() })
		require.GreaterOrEqual(t, i, 0, "the install is audited")
		require.Equal(t, business.ActorTypeSystem, events[i].ActorType)
		require.Empty(t, events[i].ActorID, "no person installed it")
		require.Equal(t, "composition", events[i].Payload["by"])
	})

	t.Run("a person never uninstalls a module", func(t *testing.T) {
		inst := installed(fixtureOrganization, "conformance-composed")
		err := h.svc.UninstallSolution(h.ctx, conformanceAlex, fixtureOrganization, inst.GetId())
		require.ErrorContains(t, err, "only its delivered withdrawal retires it")
		require.NotNil(t, installed(fixtureOrganization, "conformance-composed"), "it stays installed")
	})

	t.Run("an organization whose owner lost administration still gets its modules", func(t *testing.T) {
		// Two people of no other organization, so nobody else's session changes.
		const org, newcomer, steward, module = "00000000-0000-7000-8000-0000000002c2", "00000000-0000-7000-8000-0000000000e4", "00000000-0000-7000-8000-0000000000e5", "conformance-composed-later"
		_, err := h.svc.CreateFixtureOrganization(h.ctx, newcomer, &gen.CreateOrganizationRequest{Name: "Composition Owner Left"}, org)
		require.NoError(t, err)
		require.NoError(t, h.svc.AddOrgMember(h.ctx, newcomer, &gen.AddOrgMemberRequest{OrgId: org, UserId: steward, Role: gen.OrgRole_ORG_ROLE_ADMIN}))
		require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
			_, err := storetx.Tx(ctx).Exec(ctx, `UPDATE public.organization_members SET role = 'member' WHERE org_id = $1 AND user_id = $2`, org, newcomer)
			return err
		}))
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: module, ceilings: []*authorityv1.WorkScopeV1{wireScope(module+".item", "read")}})
		inst := installed(org, module)
		require.NotNil(t, inst, "installed though the organization's owner is no administrator now")
		require.Equal(t, steward, inst.GetOwnerPrincipalId(), "its owner of record is a current administrator")
	})

	t.Run("a module page selecting a standing role is reported, never installed", func(t *testing.T) {
		const page = "conformance-composed-selecting"
		entry := wireScope(page+".entry", "read")
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: page, ceilings: []*authorityv1.WorkScopeV1{entry}, installationRole: "user",
			page:  &solutionhost.Frontend{Title: "Selecting page", ExposedModule: "./Page", HostContract: 1, Payload: h.pagePayload},
			roles: map[string][]*authorityv1.WorkScopeV1{"admin": {entry}, "user": {entry}}})
		for _, org := range orgs {
			require.Nil(t, installed(org, page), "not installed at %s", org)
		}
		err := h.svc.KeepAuthorityCoreCurrent(h.ctx)
		require.ErrorContains(t, err, page)
		require.ErrorContains(t, err, `selects the standing role "user"`)
	})

	t.Run("a role-declaring module is installed this way and has no access until set up", func(t *testing.T) {
		const page = "conformance-composed-page"
		entry := wireScope(page+".entry", "read")
		deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: page, ceilings: []*authorityv1.WorkScopeV1{entry}, installationRole: domain.NoInstallationRole,
			page:  &solutionhost.Frontend{Title: "Composed page", ExposedModule: "./Page", HostContract: 1, Payload: h.pagePayload},
			roles: map[string][]*authorityv1.WorkScopeV1{"admin": {entry}, "user": {entry}}})
		for _, org := range orgs {
			inst := installed(org, page)
			require.NotNil(t, inst, "the module page is installed at %s by composition", org)
			grants, err := h.core.ListRoleGrants(h.ctx, authority.Person{ID: map[string]string{fixtureOrganization: conformanceAlex, globexOrganization: conformanceZoe}[org], Organization: org}, org, inst.GetId())
			require.NoError(t, err)
			require.Empty(t, grants, "nobody holds a role on it until it is set up")
		}
	})

	t.Run("a set-up module page's grants are edited from its Setup page", func(t *testing.T) {
		const page = "conformance-composed-page"
		inst := installed(fixtureOrganization, page)
		require.NotNil(t, inst)
		sess, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(h.ctx, &sessionv1.SignInRequest{FixtureToken: "fixture-alex"})
		require.NoError(t, err)
		alex := metadata.AppendToOutgoingContext(h.ctx, "authorization", "Bearer "+sess.GetBearer())
		client := installationv1.NewInstallationServiceClient(h.conn)
		// The Setup page reads the roles from the installation read, which
		// answers the module page's declared roles on its composition
		// installation; the offer read refuses a module.
		listed, err := client.List(alex, &installationv1.ListRequest{OrganizationId: fixtureOrganization})
		require.NoError(t, err)
		var roles []string
		for _, i := range listed.GetInstallations() {
			if i.GetId() == inst.GetId() {
				roles = i.GetRoles()
			}
		}
		require.Equal(t, []string{"admin", "user"}, roles)
		grant := &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: inst.GetId(), Role: "user", PersonId: conformanceMaya}
		_, err = client.GrantRole(alex, grant)
		require.NoError(t, err)
		grants, err := client.ListRoleGrants(alex, &installationv1.ListRoleGrantsRequest{OrganizationId: fixtureOrganization, InstallationId: inst.GetId()})
		require.NoError(t, err)
		require.Len(t, grants.GetGrants(), 1)
		require.Equal(t, conformanceMaya, grants.GetGrants()[0].GetPersonId())
		_, err = client.RevokeRole(alex, &installationv1.RevokeRoleRequest{OrganizationId: fixtureOrganization, InstallationId: inst.GetId(), Role: "user", PersonId: conformanceMaya})
		require.NoError(t, err)
		grants, err = client.ListRoleGrants(alex, &installationv1.ListRoleGrantsRequest{OrganizationId: fixtureOrganization, InstallationId: inst.GetId()})
		require.NoError(t, err)
		require.Empty(t, grants.GetGrants())
	})

	t.Run("a page's binding is told every composed module, each saying whether it declares roles", func(t *testing.T) {
		read := func(include bool, token string) *gen.ListSolutionEntitlementsResponse {
			t.Helper()
			out, err := h.svc.ListSolutionEntitlements(h.ctx, &gen.ListSolutionEntitlementsRequest{OrgId: fixtureOrganization, SubjectId: conformanceMaya, IncludeComposedModules: include, PageToken: token})
			require.NoError(t, err)
			return out
		}
		composed := map[string]*gen.ComposedModuleInstallation{}
		for _, c := range read(true, "").GetComposedModules() {
			composed[c.GetTargetId()] = c
		}
		for _, module := range []string{"conformance-composed", "documents"} {
			inst := installed(fixtureOrganization, module)
			require.Contains(t, composed, inst.GetTargetId(), "%s is named by its composition installation", module)
			require.Equal(t, inst.GetId(), composed[inst.GetTargetId()].GetInstallationId(), "%s is named by its composition installation", module)
			require.False(t, composed[inst.GetTargetId()].GetRoleGated(), "%s declares no roles", module)
		}
		// A module page declaring roles is named too, as role-gated: a page
		// consuming it through its own binding acts in this installation on
		// the person's role at that page, whatever the person holds here.
		page := installed(fixtureOrganization, "conformance-composed-page")
		require.Contains(t, composed, page.GetTargetId(), "a module declaring roles is named by its composition installation")
		require.Equal(t, page.GetId(), composed[page.GetTargetId()].GetInstallationId())
		require.True(t, composed[page.GetTargetId()].GetRoleGated(), "and says it declares roles")
		for _, e := range read(true, "").GetEntitlements() {
			require.NotEqual(t, page.GetTargetId(), e.GetTargetId(), "naming a composed module entitles nobody to it")
			if c, ok := composed[e.GetTargetId()]; ok {
				require.True(t, c.GetRoleGated(), "a module without roles is never an entitlement")
			}
		}
		require.Empty(t, read(false, "").GetComposedModules(), "the navigation and the proxy do not ask, and are not answered")
		require.Empty(t, read(true, page.GetId()).GetComposedModules(), "a later page carries none")
	})

	t.Run("withdrawal revokes in every organization", func(t *testing.T) {
		const module = "conformance-composed"
		ids := map[string]string{}
		for _, org := range orgs {
			ids[org] = installed(org, module).GetId()
		}
		withdrawModule(t, h.ctx, h.conn, h.signer, module, 2)
		for _, org := range orgs {
			read, _, err := h.svc.GetInstallation(h.ctx, org, ids[org])
			require.NoError(t, err)
			require.Equal(t, gen.InstallationStatus_INSTALLATION_STATUS_REVOKED, read.GetStatus(), "the withdrawn module's installation at %s is revoked", org)
		}
	})

	// What a delivery and a mint cost the store is counted in transactions,
	// never in time: the same module delivered to a host composing more
	// modules, in the same organizations, opens no more of them, and neither
	// does the same mint. A read per composed module, a write per delivered
	// binding or a verification read per applied manifest each made a
	// delivery cost what the host already composes, and a composition of
	// seventy modules took a delivery's deadline.
	t.Run("a delivery and a mint open no more transactions on a host composing more modules", func(t *testing.T) {
		// The mint needs a records grant even when this case runs alone.
		// Establish it before either transaction sample.
		alex := authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}
		records := installedModule(t, h.ctx, h.core, alex, "records")
		_, err := h.core.GrantRoleAsHost(h.ctx, authority.RoleRequest{
			Organization: fixtureOrganization, InstallationID: records, Role: domain.AdminRole, PersonID: conformanceAlex,
		})
		require.NoError(t, err)

		counted := func(do func()) (opened int64, sites map[string]int64) {
			t.Helper()
			before, orgBefore := infra.ControlPlaneCounters(), infra.OrgTxCount()
			do()
			sites = map[string]int64{}
			for site, n := range infra.ControlPlaneCounters() {
				if d := n - before[site]; d != 0 {
					sites[site] = d
					opened += d
				}
			}
			if d := infra.OrgTxCount() - orgBefore; d != 0 {
				sites["organization transactions"] = d
				opened += d
			}
			return opened, sites
		}
		deliver := func(module string) func() {
			return func() {
				deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: module, ceilings: []*authorityv1.WorkScopeV1{wireScope(module+".item", "read")}})
			}
		}
		// Sign in immediately before each sample. Delivering the filler
		// modules can outlast a short-lived bearer. Only Issue belongs
		// inside the transaction counters, with the same person and scope.
		countMint := func() (int64, map[string]int64) {
			t.Helper()
			sess, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(h.ctx, &sessionv1.SignInRequest{FixtureToken: "fixture-alex"})
			require.NoError(t, err)
			alex := metadata.AppendToOutgoingContext(h.ctx, "authorization", "Bearer "+sess.GetBearer())
			return counted(func() {
				_, err := authorityv1.NewAuthorityServiceClient(h.conn).Issue(alex, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}},
					Audience: "records", Scopes: []*authorityv1.WorkScopeV1{wireScope("example-entries", "read")}})
				require.NoError(t, err)
			})
		}
		grew := func(first, last map[string]int64) map[string]int64 {
			out := map[string]int64{}
			for site, n := range last {
				if d := n - first[site]; d > 0 {
					out[site] = d
				}
			}
			return out
		}

		const first = "conformance-cost-first"
		firstDelivery, firstDeliverySites := counted(deliver(first))
		firstMint, firstMintSites := countMint()
		const more = 12
		for i := range more {
			deliver(fmt.Sprintf("conformance-cost-filler-%d", i))()
		}
		lastDelivery, lastDeliverySites := counted(deliver("conformance-cost-last"))
		lastMint, lastMintSites := countMint()
		for _, org := range orgs {
			require.NotNil(t, installed(org, first))
			require.NotNil(t, installed(org, "conformance-cost-last"))
		}
		t.Logf("a delivery opened %d transactions and a mint %d; with %d more modules composed, %d and %d", firstDelivery, firstMint, more+1, lastDelivery, lastMint)
		require.LessOrEqual(t, lastDelivery, firstDelivery, "a delivery with %d more modules composed opened more transactions, at: %v", more+1, grew(firstDeliverySites, lastDeliverySites))
		require.LessOrEqual(t, lastMint, firstMint, "a mint with %d more modules composed opened more transactions, at: %v", more+1, grew(firstMintSites, lastMintSites))
	})
}

// withdrawModule delivers module's withdrawal at generation, as the CLI does.
func withdrawModule(t *testing.T, ctx context.Context, conn grpc.ClientConnInterface, signer *solutionhost.InMemorySigner, module string, generation uint64) {
	t.Helper()
	manifest := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.KindModule, Generation: generation,
		Host: solutionhost.HostTarget{Coordinate: "conformance-host", Domain: "acme"}, Release: solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"}, Removed: true}
	require.NoError(t, manifest.Validate())
	raw, err := solutionhost.SignedPayload(manifest)
	require.NoError(t, err)
	_, err = compositionv1.NewCompositionServiceClient(conn).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: raw, Envelope: deliverytest.Envelope(t, raw, signer.KeyID())}, Credential: "delivery:" + module})
	require.NoError(t, err)
}
