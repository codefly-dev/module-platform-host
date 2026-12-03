//go:build !pure

package business_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"accounts/fixtures"
	"accounts/internal/deliverytest"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

const (
	legacyDeliverySigner     = "legacy-release"
	legacyDeliveryCoordinate = "legacy-host"
)

// legacyCarrier authenticates a module's own delivery workload.
type legacyCarrier struct{}

func (legacyCarrier) AuthorizeCarrier(_ context.Context, credential string, namespaces ...string) error {
	for _, namespace := range namespaces {
		if credential == "Bearer delivery:"+namespace {
			return nil
		}
	}
	return fmt.Errorf("not the delivery workload of %v", namespaces)
}

// wireSignedDelivery gives the shared service the signed delivery path a
// composed host runs, for the length of one test.
func wireSignedDelivery(t *testing.T) *solutionhost.InMemorySigner {
	t.Helper()
	isolateBindingFixture(t)
	signer := deliverytest.Signer(t, legacyDeliverySigner)
	verifier := deliverytest.Verifier(t, map[string][]string{signer.KeyID(): {"acme"}})
	testService.SetSolutionDelivery(verifier, testStore, legacyCarrier{})
	testService.SetSolutionDeliveryCoordinate(legacyDeliveryCoordinate)
	testService.SetAuthorityDocumentVerifier(func(doc, envelope []byte) (string, error) {
		return delivery.Verify(doc, envelope, map[string]crypto.PublicKey{signer.KeyID(): signer.Public()})
	})
	reconciler, err := business.NewSolutionHostBindingReconciler(testService, business.SolutionHostBindingReconcilerConfig{
		Source: business.NewDeliveredSolutionHostBindings(testService), Verifier: verifier, Coordinate: legacyDeliveryCoordinate,
	})
	require.NoError(t, err)
	testService.SetCompositionReconcile(reconciler.RunOnce)
	legacyReconciler, legacyReconcile = reconciler, reconciler.RunOnce
	// A pass derives the module registry from what it applied; the next test
	// starts from the registry this one found.
	registry := testService.ModulePrincipals()
	t.Cleanup(func() {
		testService.SetSolutionDelivery(nil, nil, nil)
		testService.SetAuthorityDocumentVerifier(nil)
		testService.SetCompositionReconcile(nil)
		testService.SetModulePrincipals(registry)
	})
	return signer
}

// legacyReconciler is the reconciler wireSignedDelivery wired, and
// legacyReconcile its pass.
var (
	legacyReconciler *business.SolutionHostBindingReconciler
	legacyReconcile  func(context.Context) error
)

// deliverSolution applies one signed solution delivery, with its authority
// document carrying roles when roles are given. A solution delivered without
// roles is a legacy delivery: the composition interface refuses it, and so
// does the authority core (a solution declares an admin role), so a pass
// never applies it. It arrives through the HTTP delivery endpoint and is
// applied as a host applied it before it decided through the core
// (ApplyBeforeTheCoreForTest): the state such a host left behind.
func deliverSolution(t *testing.T, signer *solutionhost.InMemorySigner, alias string, generation uint64, roles []*compositionv1.RoleV1) {
	t.Helper()
	m := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: alias, Alias: alias, Kind: solutionhost.KindSolution, Generation: generation,
		Host: solutionhost.HostTarget{Coordinate: legacyDeliveryCoordinate, Domain: "acme"}, Release: solutionhost.Release{Publisher: "acme", Name: alias, Version: "1.0.0"},
		Workloads: []solutionhost.Workload{{Service: "api", Container: "app"}}, Authority: &solutionhost.Authority{Principal: alias, ResourceKinds: []string{"doc"}}}
	if roles != nil {
		m.Authority.InstallationRole = domain.SolutionRole
	}
	raw, err := solutionhost.SignedPayload(m)
	require.NoError(t, err)
	if roles == nil {
		carrier := deliverytest.Carrier(t, raw, signer.KeyID())
		_, _, err = testService.ReceiveSolutionDelivery(testCtx, carrier, "Bearer delivery:"+alias)
		require.NoError(t, err)
		require.NoError(t, legacyReconciler.ApplyBeforeTheCoreForTest(testCtx, carrier))
		return
	}
	req := &compositionv1.ApplyManifestRequest{Carrier: &compositionv1.SignedManifestV1{Document: raw, Envelope: deliverytest.Envelope(t, raw, signer.KeyID())}, Credential: "delivery:" + alias}
	if roles != nil {
		doc, err := proto.Marshal(&compositionv1.AuthorityManifestV1{Module: alias, Generation: generation, CoreManifestDigest: delivery.Digest(raw), Roles: append(slices.Clone(roles), &compositionv1.RoleV1{Name: domain.SolutionRole}), InstallationRole: domain.SolutionRole,
			ScopeCeilings: []*authorityv1.WorkScopeV1{{ResourceKind: "doc", Actions: []string{"read", "write"}}}})
		require.NoError(t, err)
		envelope, err := delivery.Sign(doc, signer.KeyID(), signer.Sign)
		require.NoError(t, err)
		req.Authority = &compositionv1.SignedManifestV1{Document: doc, Envelope: envelope}
	}
	_, err = testService.ApplyComposition(testCtx, req)
	require.NoError(t, err)

}

// The legacy case: an installation made before the solution's roles were
// read holds a catalogue role as its standing role. Once the solution declares
// its roles (exactly admin and user, Codefly's module contract), exposing it
// to a team without a role is refused by name, for the catalogue's viewer and
// for its admin alike, and points to reinstalling it through the review:
// nothing guesses a solution role from a catalogue role's name, so the
// organization's admin is never the page's admin.
func TestALegacyInstallationIsNeverExposedByItsCatalogueRolesName(t *testing.T) {
	clearData(t)
	ctx := testCtx
	signer := wireSignedDelivery(t)
	alias, adminAlias := uniqueAlias("legacy-viewer"), uniqueAlias("legacy-admin")
	fixturePath := filepath.Join(t.TempDir(), "legacy.yaml")
	t.Setenv("DEV_FIXTURE_PATH", fixturePath)
	require.NoError(t, os.WriteFile(fixturePath, []byte(fmt.Sprintf(`users:
  - email: owner@legacy.test
    provider: email
    provider_id: fixture-legacy-owner
  - email: member@legacy.test
    provider: email
    provider_id: fixture-legacy-member
organizations:
  - name: Legacy Org
    owner: owner@legacy.test
    members:
      - email: member@legacy.test
        role: member
teams:
  - name: Finance
    org: Legacy Org
    members: [member@legacy.test]
installations:
  - org: Legacy Org
    target: %s
    role: viewer
    owner: owner@legacy.test
    teams: [Finance]
  - org: Legacy Org
    target: %s
    role: admin
    owner: owner@legacy.test
`, alias, adminAlias)), 0o600))

	// Delivered without roles: installed holding the built-in viewer, and the
	// second holding the built-in admin (no team, so the pass exposes nothing).
	deliverSolution(t, signer, alias, 1, nil)
	deliverSolution(t, signer, adminAlias, 1, nil)
	installations, err := fixtures.SeedWithInstallations(ctx, testService, "legacy")
	require.NoError(t, err)
	err = installations.Converge(ctx)
	require.Error(t, err, "a pending installation is not exposed yet")
	owner := seededUUIDFor(t, ctx, "fixture-legacy-owner")
	orgID := seededOrgIDFor(t, ctx, owner, "Legacy Org")
	require.Len(t, organizationInstallations(t, orgID), 2)
	// Acknowledging one can complete the other's queued step, so each is read
	// afresh before it is acknowledged.
	for _, i := range organizationInstallations(t, orgID) {
		for _, fresh := range organizationInstallations(t, orgID) {
			if fresh.GetId() == i.GetId() {
				acknowledgeInstallation(t, fresh)
			}
		}
	}
	var held, adminHeld []*gen.Installation
	for _, i := range organizationInstallations(t, orgID) {
		details, err := testService.ReadHostInstallation(ctx, orgID, i.GetId())
		require.NoError(t, err)
		if details.Role == "admin" {
			adminHeld = append(adminHeld, i)
		} else {
			held = append(held, i)
		}
	}
	require.Len(t, held, 1)
	require.Len(t, adminHeld, 1)
	before, err := testService.ReadHostInstallation(ctx, orgID, held[0].GetId())
	require.NoError(t, err)
	require.Equal(t, "viewer", before.Role)
	require.Equal(t, "e2c1df32-af5b-5ff8-9c5a-afc65532c0b1", before.RoleID, "the built-in viewer")
	err = installations.Converge(ctx)
	require.ErrorContains(t, err, "does not permit solution:use", "the built-in viewer alone exposes nothing")
	require.ErrorContains(t, err, "delivered without its authority document", "and the refusal says why the solution's role was not used")

	// The host decides through its authority core from here on, as every
	// host does now. Its boot reconciliation meets the legacy generation and
	// the core refuses it (a solution declares an admin role); the host
	// keeps serving, and the core holds no installation of it: the legacy one
	// is accounts' record alone.
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	require.ErrorContains(t, testService.ConfigureAuthorityCore(testCtx, "https://accounts.example.test", "legacy-viewer", key), `none is "admin"`)
	t.Cleanup(testService.UnconfigureAuthorityCoreForTest)
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	inCore, err := core.Installations(ctx, authority.Person{ID: owner, Organization: orgID}, orgID)
	require.NoError(t, err)
	require.Empty(t, inCore)

	// The solutions deliver their roles, which only a host deciding through
	// its core composes. Exposing a legacy installation to a team without a
	// role, the one exposure rule the fixture's pass applies on a host without
	// a core (ExposeHostInstallation), no longer guesses the solution's role
	// from the catalogue role's name: it is refused by name. On a host with one, the fixture installs a
	// role-gated target through the core instead (coreInstall), which
	// TestAFreshRunsFixtureInstallsEverySolutionActiveAndSeatsEachPersonOnTheirRole
	// covers.
	roles := []*compositionv1.RoleV1{
		{Name: domain.AdminRole, Scopes: []*authorityv1.WorkScopeV1{{ResourceKind: "doc", Actions: []string{"read", "write"}}}},
		{Name: domain.UserRole, Scopes: []*authorityv1.WorkScopeV1{{ResourceKind: "doc", Actions: []string{"read"}}}},
	}
	deliverSolution(t, signer, alias, 2, roles)
	deliverSolution(t, signer, adminAlias, 2, roles)
	teams, err := testService.ListTeams(ctx, &gen.ListTeamsRequest{OrgId: orgID})
	require.NoError(t, err)
	require.Len(t, teams.GetTeams(), 1)
	finance := teams.GetTeams()[0].GetId()
	_, err = testService.ExposeHostInstallation(ctx, owner, orgID, held[0].GetId(), finance)
	require.ErrorContains(t, err, `standing role "viewer" is not one of them`, "the catalogue's viewer is no role of the solution")
	require.ErrorContains(t, err, "reinstall it through the review", "and the refusal points to the review, never to naming a role")
	exposed, err := testService.ReadHostInstallation(ctx, orgID, held[0].GetId())
	require.NoError(t, err)
	require.Empty(t, exposed.TeamIDs, "the team holds nothing of it")
	require.Equal(t, before.RoleID, exposed.RoleID, "the standing grant is not rewritten")
	_, err = testService.ExposeHostInstallation(ctx, owner, orgID, adminHeld[0].GetId(), finance)
	require.ErrorContains(t, err, `standing role "admin" is not one of them`, "nor is the catalogue's admin the page's admin")
	adminExposed, err := testService.ReadHostInstallation(ctx, orgID, adminHeld[0].GetId())
	require.NoError(t, err)
	require.Empty(t, adminExposed.TeamIDs, "the team holds nothing of it")
}
