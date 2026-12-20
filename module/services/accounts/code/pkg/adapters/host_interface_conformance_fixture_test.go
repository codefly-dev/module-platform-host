package adapters

// The conformance fixture: what the shared suite needs from the composing
// workspace, built through this host's own paths. Modules and solutions are
// delivered as the CLI delivers them (a signed carrier and the authority's
// signed document through CompositionService.ApplyManifest). A solution is
// installed through the fixture's declared installations, which the authority
// core performs; a module by each organization's administrator through
// accounts' own install path (consentModule), which the core reads. Only the
// cluster stands in (executiontest).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/core/composition"
	modulecontract "github.com/codefly-dev/core/contracts/module"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	"accounts/internal/deliverytest"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	jobsv1 "accounts/pkg/gen/saas/jobs/v1"
	"accounts/pkg/infra"

	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
)

// conformanceFixtureName is the harness's fixture, in testdata: the dev-admin
// people with the roles, assignments and installations the suite needs.
const conformanceFixtureName = "host-interface-conformance"

// conformanceFixturePath is the absolute path of the harness's fixture.
func conformanceFixturePath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", conformanceFixtureName+".yaml"))
	require.NoError(t, err)
	return path
}

// wireScope is one work scope of the interface.
func wireScope(kind string, actions ...string) *authorityv1.WorkScopeV1 {
	return &authorityv1.WorkScopeV1{ResourceKind: kind, Actions: actions}
}

// conformanceSolution is one solution the harness delivers: its own kinds and
// the actions it serves on them, its roles, its routes and its bindings.
type conformanceSolution struct {
	prepare    func(*solutionhost.ModuleManifest)
	edges      []modulecontract.EdgeDependency
	alias      string
	generation uint64
	ceilings   []*authorityv1.WorkScopeV1
	roles      map[string][]*authorityv1.WorkScopeV1
	// owned are the installation-owned scopes of a role, by role name.
	owned map[string][]*authorityv1.WorkScopeV1
	// through are the scopes a role names through each of the solution's
	// bindings, by role name, then binding id.
	through map[string]map[string][]*authorityv1.WorkScopeV1
	// audiences are the scopes a role holds addressed to one module alone,
	// by role name, then that module's principal.
	audiences map[string]map[string][]*authorityv1.WorkScopeV1
	methods   []*compositionv1.MethodPolicyV1
	bindings  []solutionhost.AuthorityBinding
	// governance are the scopes that govern the solution's sources, as core's
	// signed manifest carries them ("<kind>:<action>").
	governance []string
	// enforcement is the enforcement profile the delivery names; empty names
	// none.
	enforcement string
}

// deliverSolution delivers s as the CLI does: core's manifest signed with the
// release key, carried by the solution's own delivery credential, and the
// authority's document bound to it by module, generation and digest.
func deliverSolution(t *testing.T, ctx context.Context, conn grpc.ClientConnInterface, signer *solutionhost.InMemorySigner, s conformanceSolution) {
	t.Helper()
	m := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: s.alias, Alias: s.alias, Kind: solutionhost.KindSolution, Generation: s.generation,
		Host: solutionhost.HostTarget{Coordinate: "conformance-host", Domain: "acme"}, Release: solutionhost.Release{Publisher: "conformance", Name: s.alias, Version: "0.1.0"},
		Workloads: []solutionhost.Workload{{Service: s.alias, Container: "app"}}, Authority: &solutionhost.Authority{Principal: s.alias, Bindings: s.bindings, InstallationRole: domain.SolutionRole, EdgeDependencies: s.edges,
			SourceGovernance: s.governance}}
	for _, ceiling := range s.ceilings {
		m.Authority.ResourceKinds = append(m.Authority.ResourceKinds, ceiling.GetResourceKind())
	}
	if s.prepare != nil {
		s.prepare(m)
	}
	raw, err := solutionhost.SignedPayload(m)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	// A solution receives owner-selected scopes, so it declares owner-aware checking.
	document := &compositionv1.AuthorityManifestV1{Module: s.alias, Generation: s.generation, CoreManifestDigest: "sha256:" + hex.EncodeToString(sum[:]),
		ScopeCeilings: s.ceilings, Methods: s.methods, OwnerAware: true, InstallationRole: domain.SolutionRole, Enforcement: s.enforcement}
	for _, edge := range s.edges {
		document.EdgeDependencies = append(document.EdgeDependencies, &compositionv1.EdgeDependencyV1{Module: edge.Module, Presence: edge.Presence})
	}
	roles := maps.Clone(s.roles)
	if _, explicit := roles[domain.SolutionRole]; !explicit {
		roles[domain.SolutionRole] = nil
	}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		scopes := roles[name]
		role := &compositionv1.RoleV1{Name: name, Scopes: scopes, InstallationOwnedScopes: s.owned[name]}
		for _, binding := range slices.Sorted(maps.Keys(s.through[name])) {
			role.Through = append(role.Through, &compositionv1.RoleThroughV1{Binding: binding, Scopes: s.through[name][binding]})
		}
		for _, audience := range slices.Sorted(maps.Keys(s.audiences[name])) {
			role.Audiences = append(role.Audiences, &compositionv1.RoleAudienceV1{Audience: audience, Scopes: s.audiences[name][audience]})
		}
		document.Roles = append(document.Roles, role)
	}
	doc, err := (proto.MarshalOptions{Deterministic: true}).Marshal(document)
	require.NoError(t, err)
	envelope, err := delivery.Sign(doc, signer.KeyID(), signer.Sign)
	require.NoError(t, err)
	_, err = compositionv1.NewCompositionServiceClient(conn).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier:   &compositionv1.SignedManifestV1{Document: raw, Envelope: deliverytest.Envelope(t, raw, signer.KeyID())},
		Authority: &compositionv1.SignedManifestV1{Document: doc, Envelope: envelope}, Credential: "delivery:" + s.alias,
	})
	require.NoError(t, err, "deliver solution %s", s.alias)
}

// conformanceModule is one module the harness composes: its own kinds, each
// with the actions it serves, and its bindings. A module checks resource
// owners, so it declares owner-aware checking.
type conformanceModule struct {
	releaseVersion   string
	installationRole string
	alias            string
	ceilings         []*authorityv1.WorkScopeV1
	bindings         []solutionhost.AuthorityBinding
	// generation is the delivery's generation; zero delivers the first.
	generation uint64
	// page is core's manifest's frontend, and roles the roles a page declares.
	page  *solutionhost.Frontend
	roles map[string][]*authorityv1.WorkScopeV1
	// through are the scopes a page's role names through each of the
	// module's bindings, by role name, then binding id.
	through map[string]map[string][]*authorityv1.WorkScopeV1
	// audiences are the scopes a page's role holds addressed to one module
	// alone, by role name, then that module's principal.
	audiences map[string]map[string][]*authorityv1.WorkScopeV1
	// methods are what each operation the module serves requires.
	methods []*compositionv1.MethodPolicyV1
	// ownerUnaware: the module checks no owner (owner_aware false);
	// sharedKinds are the served kinds it declares unowned.
	ownerUnaware bool
	sharedKinds  []string
	// dependencies are the service dependencies core's manifest declares.
	dependencies []solutionhost.ServiceDependency
}

// deliverModule delivers m as the CLI does: core's manifest signed with the
// release key, carried by the module's own delivery credential, and the
// authority's document bound to it by module, generation and digest.
func deliverModule(t *testing.T, ctx context.Context, conn grpc.ClientConnInterface, signer *solutionhost.InMemorySigner, m conformanceModule) {
	t.Helper()
	require.NoError(t, tryDeliverModule(t, ctx, conn, signer, m), "deliver module %s", m.alias)
}

// tryDeliverModule is deliverModule answering the composition's refusal
// instead of failing on it.
func tryDeliverModule(t *testing.T, ctx context.Context, conn grpc.ClientConnInterface, signer *solutionhost.InMemorySigner, m conformanceModule) error {
	t.Helper()
	generation := max(m.generation, 1)
	version := m.releaseVersion
	if version == "" {
		version = "0.1.0"
	}
	manifest := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: m.alias, Alias: m.alias, Kind: solutionhost.KindModule, Generation: generation,
		Host: solutionhost.HostTarget{Coordinate: "conformance-host", Domain: "acme"}, Release: solutionhost.Release{Publisher: "conformance", Name: m.alias, Version: version},
		Workloads: []solutionhost.Workload{{Service: m.alias, Container: "app"}}, Authority: &solutionhost.Authority{Principal: m.alias, Bindings: m.bindings, InstallationRole: m.installationRole,
			ServiceDependencies: m.dependencies},
		Frontend: m.page}
	for _, ceiling := range m.ceilings {
		manifest.Authority.ResourceKinds = append(manifest.Authority.ResourceKinds, ceiling.GetResourceKind())
	}
	raw, err := solutionhost.SignedPayload(manifest)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	document := &compositionv1.AuthorityManifestV1{Module: m.alias, Generation: generation,
		CoreManifestDigest: "sha256:" + hex.EncodeToString(sum[:]), ScopeCeilings: m.ceilings, Methods: m.methods, OwnerAware: !m.ownerUnaware, InstallationRole: m.installationRole,
		SharedKinds: m.sharedKinds}
	for _, name := range slices.Sorted(maps.Keys(m.roles)) {
		role := &compositionv1.RoleV1{Name: name, Scopes: m.roles[name]}
		for _, binding := range slices.Sorted(maps.Keys(m.through[name])) {
			role.Through = append(role.Through, &compositionv1.RoleThroughV1{Binding: binding, Scopes: m.through[name][binding]})
		}
		for _, audience := range slices.Sorted(maps.Keys(m.audiences[name])) {
			role.Audiences = append(role.Audiences, &compositionv1.RoleAudienceV1{Audience: audience, Scopes: m.audiences[name][audience]})
		}
		document.Roles = append(document.Roles, role)
	}
	doc, err := (proto.MarshalOptions{Deterministic: true}).Marshal(document)
	require.NoError(t, err)
	envelope, err := delivery.Sign(doc, signer.KeyID(), signer.Sign)
	require.NoError(t, err)
	_, err = compositionv1.NewCompositionServiceClient(conn).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier:   &compositionv1.SignedManifestV1{Document: raw, Envelope: deliverytest.Envelope(t, raw, signer.KeyID())},
		Authority: &compositionv1.SignedManifestV1{Document: doc, Envelope: envelope}, Credential: "delivery:" + m.alias,
	})
	return err
}

// teamNamed is the id of the organisation's team called name.
func teamNamed(t *testing.T, ctx context.Context, svc *business.Service, orgID, name string) string {
	t.Helper()
	var teams []*gen.Team
	require.NoError(t, svc.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		teams, err = svc.Store().ListTeams(ctx, orgID, "")
		return err
	}))
	for _, team := range teams {
		if team.GetName() == name {
			return team.GetId()
		}
	}
	t.Fatalf("organization %s has no team %q", orgID, name)
	return ""
}

// reconsentModule is an organization administrator installing module again
// at org, through the same module path composition uses, holding none: a
// consent at the module's current ceiling, over whatever its installation
// held (a narrowing, an earlier generation).
func reconsentModule(ctx context.Context, svc *business.Service, store *infra.PostgresStore, org, admin, module string) error {
	// The owner of record stays the installation's.
	installation, _, err := svc.InstallFixtureTarget(ctx, admin, org, module, "", "")
	if err != nil {
		return fmt.Errorf("install %s at %s again: %w", module, org, err)
	}
	return completeInstallStep(ctx, store, installation)
}

// consentModule is the suite's InstallModule: the module installed at org
// by composition, its install step completed on the durable queue; a module
// composition did not install (one selecting a standing role) is installed by
// org's administrator through accounts' own path (a role of the
// organization, an approval of the reviewed target and generation). Nothing
// writes an installation directly; the authority core reads the one this
// makes.
func consentModule(ctx context.Context, svc *business.Service, store *infra.PostgresStore, org, admin, module string) error {
	// The host installs every composed module holding none by composition,
	// at delivery: what is left here is to complete a pending install step.
	// Nothing installed by composition is installed or consented to again.
	if installed, err := svc.ActiveOrPendingModuleInstallation(ctx, org, module); err != nil {
		return err
	} else if installed != nil {
		return completeInstallStep(ctx, store, installed)
	}
	// One role per module and organization: a consent given again keeps the
	// role the installation holds, which is immutable.
	authority, err := svc.DeliveredSolutionAuthority(ctx, module)
	if err != nil {
		return err
	}
	role := "Use " + module
	// A module declaring installation_role none holds no standing authority:
	// its consent names no role, as a fixture row for it names none.
	if core, err := svc.AuthorityCore(); err == nil {
		if m, err := core.Composed(ctx, module); err == nil && m.InstallationRole == domain.NoInstallationRole {
			// A module page is installed by composition once; a redelivery
			// that adds or drops a role keeps that installation as it is,
			// its grants and the capabilities they issued included.
			if len(m.Roles) > 0 {
				if id, err := svc.WorkContextAudienceInstallation(ctx, org, module); err == nil && id != "" {
					return nil
				}
			}
			installation, _, err := svc.InstallFixtureTarget(ctx, admin, org, module, "", admin)
			if err != nil {
				return fmt.Errorf("install %s at %s: %w", module, org, err)
			}
			return completeInstallStep(ctx, store, installation)
		}
	}
	if authority == nil {
		// A module page that has since dropped its roles keeps the role it
		// was installed holding, one of the roles it declared then: no
		// consent names that role again, so there is none to give.
		if id, err := svc.WorkContextAudienceInstallation(ctx, org, module); err == nil {
			held, err := svc.ReadHostInstallation(ctx, org, id)
			if err != nil {
				return err
			}
			if held.Role == domain.AdminRole {
				return nil
			}
		}
	}
	if authority != nil {
		role = domain.AdminRole
	} else if err := store.WithOrgTx(ctx, org, func(ctx context.Context) error {
		return store.CreateRole(ctx, &gen.Role{Id: business.NewIDString(), OrgId: org, Name: role, Permissions: []*gen.Permission{{Resource: "solution", Action: "use"}}})
	}); err != nil && !strings.Contains(err.Error(), "roles_org_id_name_key") {
		return err
	}
	installation, _, err := svc.InstallFixtureTarget(ctx, admin, org, module, role, admin)
	if err != nil {
		return fmt.Errorf("install %s at %s: %w", module, org, err)
	}
	return completeInstallStep(ctx, store, installation)
}

// completeInstallStep completes the installation's step on the durable queue,
// as the install worker would, until the installation is active.
func completeInstallStep(ctx context.Context, store *infra.PostgresStore, installation *gen.Installation) error {
	if installation.GetStatus() != gen.InstallationStatus_INSTALLATION_STATUS_PENDING {
		return nil
	}
	pool, err := infra.NewJobWorkerPool(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	worker := infra.NewPostgresJobStore(pool)
	for range 1000 {
		batch, err := worker.Claim(ctx, &jobsv1.ClaimJobsRequest{Queue: business.InstallationStepQueue, WorkerId: "conformance-install", Limit: 1, LeaseDuration: durationpb.New(time.Minute)})
		if err != nil {
			return err
		}
		if len(batch.GetJobs()) != 1 {
			return fmt.Errorf("installation %s: no installation step is enqueued", installation.GetId())
		}
		job := batch.GetJobs()[0]
		if err := worker.Complete(ctx, &jobsv1.CompleteJobRequest{Lease: &jobsv1.JobLeaseReference{JobId: job.GetId(), WorkerId: job.GetLease().GetOwner(), LeaseToken: job.GetLease().GetToken()}}); err != nil {
			return err
		}
		if job.GetAttributes()["installation_step.id"] != installation.GetId() {
			continue
		}
		var current *gen.Installation
		if err := store.WithOrgTx(ctx, installation.GetOrgId(), func(ctx context.Context) error {
			var err error
			current, _, err = store.GetInstallation(ctx, installation.GetOrgId(), installation.GetId())
			return err
		}); err != nil {
			return err
		}
		if current.GetStatus() != gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE {
			return fmt.Errorf("installation %s is %s after its step: %s", installation.GetId(), current.GetStatus(), current.GetFailureReason())
		}
		return nil
	}
	return fmt.Errorf("installation %s never completed its step", installation.GetId())
}

// conformancePageSource serves the one signed page payload the suite's module
// page declares: this host applies a page only once its signed payload is
// prepared, so the suite delivers this payload (Fixture.PagePayload).
type conformancePageSource struct {
	digest solutionhost.PayloadDigest
	data   []byte
}

func (s conformancePageSource) Open(_ context.Context, digest solutionhost.PayloadDigest) (io.ReadCloser, error) {
	if digest != s.digest {
		return nil, fmt.Errorf("no page payload %s", digest)
	}
	return io.NopCloser(bytes.NewReader(s.data)), nil
}

// conformancePage is a page payload exposing ./Page, and its source.
func conformancePage(t *testing.T) (*solutionhost.FrontendPayload, conformancePageSource) {
	t.Helper()
	dir := t.TempDir()
	for name, value := range map[string]string{
		"mf-manifest.json": `{"metaData":{"globalName":"conformance","publicPath":"auto","remoteEntry":{"name":"entry.js","type":"global"}},"exposes":[{"path":"./Page","assets":{"js":{"async":["page.js"]}}}]}`,
		"entry.js":         "import('./page.js')", "page.js": "export default null",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600))
	}
	data, digest, err := composition.CanonicalArchive(dir)
	require.NoError(t, err)
	return &solutionhost.FrontendPayload{Artifact: "frontend", Digest: solutionhost.PayloadDigest(digest), MediaType: "application/x-tar"},
		conformancePageSource{digest: solutionhost.PayloadDigest(digest), data: data}
}
