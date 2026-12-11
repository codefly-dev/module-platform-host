//go:build !pure

package adapters

// What a module this host stopped serving had obtained, anywhere.
//
// A module the store holds in-process that a restarted host no longer lists
// is served nothing at its own audience (host_interface_unlisted_module_test.go).
// That alone leaves standing everything it obtained while it was served, for
// other audiences. This holds the host to refusing each shape of it, at the
// audience it is addressed to, on the same restartable host and composition:
// the module's own capability, its installation's, a hop it made on a
// person's capability, and a synthetic identity it minted; and to issuing no
// hop on any of them, to any module. The same four shapes obtained through a
// module the host still lists stand throughout, and once the module is listed
// again by the next start, everything it obtained is served again.

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/status"

	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

// obtained is one capability a module obtained: where it is addressed, and a
// kind it holds there to list.
type obtained struct{ token, audience, kind string }

// obtainedThrough is each shape of capability module obtains, by name.
func (w unlistedModuleWorld) obtainedThrough(module string) map[string]obtained {
	w.t.Helper()
	t, client := w.t, w.probe.authority()
	credential := &authorityv1.WorkloadCredential{Credential: w.h.credential(module, module)}
	root, err := w.probe.issue(restartSeededToken, module)
	require.NoError(t, err)
	hop, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root},
		Actor: credential, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	require.NoError(t, err, "%s hops on a person's capability", module)
	own, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Workload{Workload: credential},
		OperationBindingId: unlistedHeadless, Audience: unlistedVault, OrganizationId: fixtureOrganization})
	require.NoError(t, err, "%s is issued its own capability", module)
	agent, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: w.installations[module]}},
		Actor: credential, OperationBindingId: unlistedBinding, Audience: unlistedStore})
	require.NoError(t, err, "%s's installation acts for itself", module)
	// A synthetic identity the module's workload mints, which holds the
	// desk's user role: it is addressed to the desk.
	identity := "synthetic:" + module
	p := w.h.process()
	require.NoError(t, p.svc.ConfigureSyntheticIdentityAsOperator(w.ctx, conformanceOperator, domain.SyntheticIdentity{ID: identity, Organization: fixtureOrganization, Minters: []string{module}}))
	_, err = p.core.GrantRoleAsHost(w.ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: installedModule(t, w.ctx, p.core, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}, restartSeededTarget),
		Role: domain.UserRole, PersonID: identity})
	require.NoError(t, err)
	synthetic, err := client.Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Synthetic{Synthetic: &authorityv1.SyntheticIdentityRef{IdentityId: identity}},
		Actor: credential, Audience: restartSeededTarget})
	require.NoError(t, err, "%s mints a synthetic identity", module)
	out := map[string]obtained{
		"a hop it made on a person's capability": {hop.GetToken(), unlistedStore, unlistedRowKind},
		"its own capability":                     {own.GetToken(), unlistedVault, unlistedBlobKind},
		"its installation's capability":          {agent.GetToken(), unlistedStore, unlistedRowKind},
		"a synthetic identity it minted":         {synthetic.GetToken(), restartSeededTarget, restartSeededTarget + ".item"},
	}
	for shape, o := range out {
		decoded, err := workcontext.Decode(o.token)
		require.NoError(t, err)
		require.Contains(t, authority.SourceModules(decoded.Context()), module, "%s names the module it came through", shape)
		require.NotEqual(t, module, o.audience, "%s is addressed to another audience than the module's own", shape)
	}
	return out
}

// asks are the three questions asked about a capability at its audience.
func (w unlistedModuleWorld) asks(o obtained) map[string]error {
	client := w.probe.authority()
	_, check := client.Check(w.ctx, &authorityv1.CheckRequest{Token: o.token, Audience: o.audience})
	_, advisory := client.Check(w.ctx, &authorityv1.CheckRequest{Token: o.token, Audience: o.audience, Advisory: true})
	return map[string]error{"Check": check, "the advisory Check": advisory, "ListResources": w.listing(o.token, o.audience, o.kind)}
}

// deeper is the store's own hop, through its binding to the vault, on a
// capability it was handed.
func (w unlistedModuleWorld) deeper(parent string) error {
	_, err := w.probe.authority().Issue(w.ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent},
		Actor: &authorityv1.WorkloadCredential{Credential: w.h.credential(unlistedStore, unlistedStore)}, OperationBindingId: unlistedDeeper, Audience: unlistedVault})
	return err
}

func TestAccountsRefusesEverywhereWhatAModuleItNoLongerServesObtained(t *testing.T) {
	w := composeUnlistedModuleWorld(t)
	refused, stands := w.obtainedThrough(unlistedModule), w.obtainedThrough(listedModule)
	// A person's own capability, which no module obtained.
	own, err := w.probe.issue(restartSeededToken, restartSeededTarget)
	require.NoError(t, err)
	served := func(t *testing.T, when string, through map[string]obtained) {
		t.Helper()
		for shape, o := range through {
			for ask, err := range w.asks(o) {
				require.NoError(t, err, "%s: %s of %s, at %s", when, ask, shape, o.audience)
			}
		}
		require.NoError(t, w.deeper(through["a hop it made on a person's capability"].token), "%s: the store hops on what the module handed it", when)
	}
	served(t, "while the host lists the module", refused)
	served(t, "while the host lists the module", stands)

	w.restartListing(listedModule)
	require.Equal(t, []string{unlistedModule}, w.h.process().svc.RefusedModules())

	t.Run("each shape of what the module obtained is refused at the audience it is addressed to", func(t *testing.T) {
		for shape, o := range refused {
			for ask, err := range w.asks(o) {
				require.True(t, notServedRefusal(err), "%s of %s, at %s, once the host stopped serving the module: %v", ask, shape, o.audience, err)
				require.Contains(t, status.Convert(err).Message(), unlistedModule, "%s of %s names the module", ask, shape)
			}
		}
	})
	t.Run("no hop is issued on what the module obtained, by a module the host serves, to any audience", func(t *testing.T) {
		err := w.deeper(refused["a hop it made on a person's capability"].token)
		require.True(t, notServedRefusal(err), "the store's hop to the vault on the unlisted module's hop: %v", err)
		require.Contains(t, status.Convert(err).Message(), unlistedModule)
	})
	t.Run("the same shapes through a module the host lists stand, and so does a person's own capability", func(t *testing.T) {
		served(t, "after the restart", stands)
		require.NoError(t, w.probe.check(own, restartSeededTarget))
	})
	t.Run("listed again by the next start, everything the module obtained is served again", func(t *testing.T) {
		w.restartListing(unlistedModule, listedModule)
		require.Empty(t, w.h.process().svc.RefusedModules())
		served(t, "listed again", refused)
		served(t, "listed again", stands)
	})
}
