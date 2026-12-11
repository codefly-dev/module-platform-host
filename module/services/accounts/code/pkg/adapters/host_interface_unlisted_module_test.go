//go:build !pure

package adapters

// A module the store holds under the in-process enforcement profile that a
// restarted host no longer lists: it is served nothing until it is listed
// again, and everything else is served as it was.
//
// This is held on a host of its own (the restartable host of
// host_interface_production_restart_test.go: its own database, real starts),
// and never on the shared conformance harness. What changes here is the
// host's configuration, and a host reads its configuration when it starts:
// the list is changed between two starts, as an operator changes
// AUTHORITY_IN_PROCESS_MODULES between two rollouts, and each start builds
// its own store, service, authority core and servers. Rebuilding the core
// inside a harness other cases share would leave every later case holding a
// core built under a configuration the host no longer has.

import (
	"context"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

const (
	// unlistedModule is the in-process solution the host stops listing, and
	// listedModule one it goes on listing. Each hops to unlistedStore, a
	// module behind the hop, through its "rows" binding.
	unlistedModule, listedModule = "unlisted-probe", "listed-probe"
	unlistedStore                = "unlisted-store"
	unlistedRowKind              = unlistedStore + ".row"
	unlistedBinding              = "rows"
	unlistedHeadless             = "service"
	// unlistedVault is a module the store reaches through its own "deeper"
	// binding: where the store hops on what it was handed.
	unlistedVault, unlistedDeeper = "unlisted-vault", "deeper"
	unlistedBlobKind              = unlistedVault + ".blob"
)

// unlistedModuleWorld is the composition the cases of this file ask about, on
// a restartable host: the two in-process solutions installed at Acme, Remi
// holding the user role on each.
type unlistedModuleWorld struct {
	t     *testing.T
	ctx   context.Context
	h     *restartableHost
	probe restartProbe
	// installations are the two solutions' installations at Acme, by module.
	installations map[string]string
}

// notServedRefusal is whether err is the refusal of a module this host does
// not serve: the authority core's, PermissionDenied and saying so.
func notServedRefusal(err error) bool {
	return status.Code(err) == codes.PermissionDenied && strings.Contains(status.Convert(err).Message(), "is not served")
}

// restartListing restarts the host listing modules for the in-process
// profile, and nothing else changed.
func (w unlistedModuleWorld) restartListing(modules ...string) {
	w.t.Helper()
	w.h.mu.Lock()
	w.h.cfg.InProcessModules = strings.Join(modules, ",")
	w.h.mu.Unlock()
	w.h.restart(w.t)
}

// composeUnlistedModuleWorld starts a host that lists both solutions,
// delivers the store and the two solutions as a composition delivers them,
// the solutions naming the in-process profile, and installs them at Acme.
func composeUnlistedModuleWorld(t *testing.T) unlistedModuleWorld {
	t.Helper()
	ctx := restartDependencies(t)
	h := newRestartableHost(t, ctx)
	h.compose(t)
	w := unlistedModuleWorld{t: t, ctx: ctx, h: h, probe: restartProbe{t: t, h: h}, installations: map[string]string{}}
	w.restartListing(unlistedModule, listedModule)
	p := h.process()
	row, blob := wireScope(unlistedRowKind, "read"), wireScope(unlistedBlobKind, "read")
	// The vault's blobs are owned by nobody: a kind a solution's own workload
	// may be issued a capability on.
	deliverModule(t, ctx, p.conn, h.releaseSigner, conformanceModule{alias: unlistedVault, ceilings: []*authorityv1.WorkScopeV1{blob}, sharedKinds: []string{unlistedBlobKind}})
	deliverModule(t, ctx, p.conn, h.releaseSigner, conformanceModule{alias: unlistedStore, ceilings: []*authorityv1.WorkScopeV1{row},
		bindings: []solutionhost.AuthorityBinding{{ID: unlistedDeeper, Audience: unlistedVault, Operations: map[string][]string{"invoke": {unlistedBlobKind + ":read"}}}}})
	for _, module := range []string{unlistedVault, unlistedStore} {
		require.NoError(t, consentModule(ctx, p.svc, p.store, fixtureOrganization, conformanceAlex, module))
	}
	for _, module := range []string{unlistedModule, listedModule} {
		item := wireScope(module+".item", "read")
		deliverSolution(t, ctx, p.conn, h.releaseSigner, conformanceSolution{alias: module, generation: 1, enforcement: enforce.InProcess,
			ceilings: []*authorityv1.WorkScopeV1{item},
			// The installation's own role reads the rows too: what its agent
			// acts with through the binding.
			roles: map[string][]*authorityv1.WorkScopeV1{domain.AdminRole: {item, row}, domain.UserRole: {item, row}, domain.SolutionRole: {item, row}},
			// What the store reaches through its own binding is named through
			// the solution's binding to the store.
			through: map[string]map[string][]*authorityv1.WorkScopeV1{
				domain.AdminRole: {unlistedBinding: {blob}}, domain.UserRole: {unlistedBinding: {blob}}},
			bindings: []solutionhost.AuthorityBinding{
				{ID: unlistedBinding, Audience: unlistedStore, Operations: map[string][]string{"invoke": {unlistedRowKind + ":read"}}},
				// A dedicated headless binding: what the solution's own
				// workload is issued a capability of its own through.
				{ID: unlistedHeadless, Audience: unlistedVault, Operations: map[string][]string{"headless": {unlistedBlobKind + ":read"}}}}})
		installation, err := installConformanceSolution(ctx, p.svc, p.core, module, "", conformanceAlex)
		require.NoError(t, err)
		require.Equal(t, domain.Active, installation.Status)
		_, err = p.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: installation.ID, Role: domain.UserRole, PersonID: restartRemi})
		require.NoError(t, err)
		w.installations[module] = installation.ID
	}
	return w
}

// listing asks which resources a capability covers at audience.
func (w unlistedModuleWorld) listing(token, audience, kind string) error {
	_, err := w.probe.authority().ListResources(w.ctx, &authorityv1.ListResourcesRequest{Token: token, Audience: audience, ResourceKind: kind, Action: "read"})
	return err
}

func TestAccountsServesNothingAtAModuleItNoLongerListsInProcess(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	probe := w.probe
	require.Empty(t, w.h.process().svc.RefusedModules(), "a host that lists every module it holds in-process refuses none")
	// What Remi holds at each solution and at the desk, issued while the
	// host lists both.
	held := map[string]string{}
	for _, audience := range []string{unlistedModule, listedModule, restartSeededTarget} {
		token, err := probe.issue(restartSeededToken, audience)
		require.NoError(t, err, "Remi is issued at %s while the host lists it", audience)
		require.NoError(t, probe.check(token, audience))
		held[audience] = token
	}
	require.NoError(t, w.listing(held[unlistedModule], unlistedModule, unlistedModule+".item"))
	// Two single-use capabilities addressed to the module, minted while the
	// host lists it and presented for the first time while it does not: one
	// at Check, one at ListResources.
	once := map[string]string{}
	for _, at := range []string{"Check", "ListResources"} {
		token, err := w.h.singleUse(w.ctx, restartSeededToken, unlistedModule)
		require.NoError(t, err)
		once[at] = token
	}

	t.Run("a module held in-process that a restarted host no longer lists is served nothing", func(t *testing.T) {
		w.restartListing(listedModule)
		require.Equal(t, []string{unlistedModule}, w.h.process().svc.RefusedModules(), "the restarted host names the module it holds in-process and does not list")
		err := probe.check(held[unlistedModule], unlistedModule)
		require.True(t, notServedRefusal(err), "a check at the unlisted module: %v", err)
		require.Contains(t, status.Convert(err).Message(), unlistedModule)
		_, err = probe.issue(restartSeededToken, unlistedModule)
		require.True(t, notServedRefusal(err), "an issue at the unlisted module: %v", err)
		// Which resources a capability covers is not answered at it either:
		// an unserved module is told nothing of what anybody holds there.
		err = w.listing(held[unlistedModule], unlistedModule, unlistedModule+".item")
		require.True(t, notServedRefusal(err), "a listing at the unlisted module: %v", err)
		// It is issued nothing: its workload makes no hop.
		_, err = probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: held[unlistedModule]},
			Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(unlistedModule, unlistedModule)}, OperationBindingId: unlistedBinding, Audience: unlistedStore})
		require.True(t, notServedRefusal(err), "a hop by the unlisted module's workload: %v", err)
		// A single-use capability is refused with the rest, at each entry
		// point it is presented at.
		require.True(t, notServedRefusal(probe.check(once["Check"], unlistedModule)), "a single-use capability checked at the unlisted module")
		require.True(t, notServedRefusal(w.listing(once["ListResources"], unlistedModule, unlistedModule+".item")), "a single-use capability listed with at the unlisted module")
	})

	t.Run("every other module is served as it was, a listed in-process one included", func(t *testing.T) {
		for _, audience := range []string{listedModule, restartSeededTarget} {
			require.NoError(t, probe.check(held[audience], audience), "what was issued at %s before the restart", audience)
			_, err := probe.issue(restartSeededToken, audience)
			require.NoError(t, err, "an issue at %s", audience)
		}
		require.NoError(t, w.listing(held[listedModule], listedModule, listedModule+".item"))
		_, err := probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: held[listedModule]},
			Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(listedModule, listedModule)}, OperationBindingId: unlistedBinding, Audience: unlistedStore})
		require.NoError(t, err, "the listed in-process module hops as it did")
	})

	t.Run("listed again by the next start, the module is served again", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		require.Empty(t, w.h.process().svc.RefusedModules())
		require.NoError(t, probe.check(held[unlistedModule], unlistedModule), "what was issued at it before it was unlisted")
		_, err := probe.issue(restartSeededToken, unlistedModule)
		require.NoError(t, err)
		require.NoError(t, w.listing(held[unlistedModule], unlistedModule, unlistedModule+".item"))
	})

	// The refusal spent nothing: the store's replay record is written when a
	// capability is admitted, never when a module is held. Each single-use
	// capability refused above is admitted now, once, and a second
	// presentation is the replay it is.
	t.Run("a single-use capability refused while the module was not served is admitted once when it is served again", func(t *testing.T) {
		require.NoError(t, probe.check(once["Check"], unlistedModule), "refused at Check while the module was held, the capability was spent on the refusal")
		require.Equal(t, codes.Unauthenticated, status.Code(probe.check(once["Check"], unlistedModule)), "a single-use capability is admitted once")
		require.NoError(t, w.listing(once["ListResources"], unlistedModule, unlistedModule+".item"), "refused at ListResources while the module was held, the capability was spent on the refusal")
		require.Equal(t, codes.Unauthenticated, status.Code(probe.check(once["ListResources"], unlistedModule)), "a single-use capability is admitted once")
	})
}
