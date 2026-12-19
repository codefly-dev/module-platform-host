//go:build !pure

package business_test

import (
	"testing"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/stretchr/testify/require"
)

// The host must publish its own methods without delivery or a datasource installation.
func TestHostSourceOperationPolicy(t *testing.T) {
	clearData(t)
	withAuthorityCore(t)
	// A restart replays the host declaration over the same durable state.
	testService.UnconfigureAuthorityCoreForTest()
	withAuthorityCore(t)
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	const target = business.SourceOperationAudience
	m, err := core.Composed(testCtx, target)
	require.NoError(t, err)
	require.Equal(t, target, m.Principal)
	require.True(t, m.OwnerAware)
	require.Len(t, m.Methods, 3)
	require.Empty(t, m.Roles)
	require.Empty(t, m.Bindings)
	require.Len(t, m.ResourceKinds, 1)
	require.Equal(t, business.SourceOperationResourceKind, m.ResourceKinds[0].GetResourceKind())
	require.ElementsMatch(t, []string{"read", "invoke"}, m.ResourceKinds[0].GetActions())
	for method, action := range map[string]string{
		gen.DatasourceService_ListSourceOperations_FullMethodName:        "read",
		gen.DatasourceService_InvokeSourceOperation_FullMethodName:       "invoke",
		gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName: "read",
	} {
		p := m.Methods[method]
		require.False(t, p.AnyCheckedCaller)
		require.Len(t, p.Requires, 1)
		require.Equal(t, business.SourceOperationResourceKind, p.Requires[0].GetResourceKind())
		require.Equal(t, []string{action}, p.Requires[0].GetActions())
	}
	owner, org := mustUserAndOrg(t, testCtx, uniqueAlias("source-policy")+"@example.test", "Source Owner", "Source Policy")
	require.NoError(t, testService.KeepAuthorityCoreCurrent(testCtx))
	caller := authority.Person{ID: owner, Organization: org}
	installs, err := core.Installations(testCtx, caller, org)
	require.NoError(t, err)
	for _, i := range installs {
		require.NotEqual(t, target, i.Target)
	}
	_, err = core.IssueForPerson(testCtx, caller, authority.IssueRequest{Audience: target})
	require.Error(t, err, "the policy alone grants no access")
}

// Only the caller is installed. The target policy must come from Accounts boot.
func sourceOperationCaller(t *testing.T) (orgID, sourceID, principalID string, mint func(authority.IssueRequest) (authority.Issued, error), revoke func()) {
	t.Helper()
	return sourceOperationCallerWith(t, func(_, _ string) string { return business.NewIDString() })
}

func sourceOperationCallerWith(t *testing.T, provision func(owner, org string) string) (orgID, sourceID, principalID string, mint func(authority.IssueRequest) (authority.Issued, error), revoke func()) {
	t.Helper()
	clearData(t)
	withAuthorityCore(t)
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	alias := uniqueAlias("reader")
	owner, org := mustUserAndOrg(t, testCtx, alias+"@example.test", alias, "Source Reader")
	source := provision(owner, org)
	const kind = business.SourceOperationResourceKind
	const target = business.SourceOperationAudience
	own := authority.Scopes{{ResourceKind: alias + ".note", Actions: []string{"read"}}}
	one := authority.Scopes{{ResourceKind: kind, Actions: []string{"invoke", "read"}, ResourceIds: []string{source}}}
	lookup := authority.Scopes{{ResourceKind: kind, Actions: []string{"read"}, ResourceIds: []string{source}}}
	roles := map[string][]*basev1.WorkScopeV1{}
	for _, role := range []string{domain.AdminRole, domain.UserRole, domain.SolutionRole} {
		roles[role] = append(own, one...)
	}
	_, err = core.ApplyModule(testCtx, domain.Module{
		Name: alias, Principal: alias, Kind: domain.KindSolution, Generation: 1,
		OwnerAware: true, InstallationRole: domain.SolutionRole, ResourceKinds: own, Roles: roles,
		Bindings: map[string]domain.Binding{"source": {ID: "source", Audience: target, InvokeScopes: one, LookupScopes: lookup}},
	})
	require.NoError(t, err)
	m, err := core.Composed(testCtx, alias)
	require.NoError(t, err)
	digest, err := authority.OfferDigest(m)
	require.NoError(t, err)
	inst := domain.Installation{ID: business.NewIDString(), Organization: org, Target: alias, Status: domain.Active, Revision: 1,
		AgentRole: domain.NoInstallationRole, PrincipalID: business.NewIDString(), InstalledBy: owner,
		Consent: domain.ConsentReceipt{OperationID: business.NewIDString(), Intent: "install", Revision: 1, Generation: 1, Digest: digest}}
	grant := domain.RoleGrant{InstallationID: inst.ID, Role: domain.UserRole, PersonID: owner}
	require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error {
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		return tx.PutRoleGrant(grant)
	}))
	t.Cleanup(func() {
		inst.Status = domain.Revoked
		require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error { return tx.PutInstallation(inst) }))
	})
	parent, err := core.IssueForPerson(testCtx, authority.Person{ID: owner, Organization: org}, authority.IssueRequest{Audience: alias})
	require.NoError(t, err)
	actor := authority.Workload{Module: alias, Organization: org}
	issue := func(req authority.IssueRequest) (authority.Issued, error) {
		return core.IssueChild(testCtx, parent.Token, actor, req)
	}
	return org, source, inst.PrincipalID, issue, func() {
		require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error { return tx.DeleteRoleGrant(grant) }))
	}
}

func TestHostSourceOperationPolicyBinding(t *testing.T) {
	_, source, principal, issue, revoke := sourceOperationCaller(t)
	const kind = business.SourceOperationResourceKind
	const target = business.SourceOperationAudience
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	check := func(child authority.Issued, method string) error {
		_, _, _, err := core.CheckMethod(testCtx, child.Token, target, method, false)
		return err
	}
	request := authority.IssueRequest{Binding: "source"}
	child, err := issue(request)
	require.NoError(t, err)
	require.NoError(t, check(child, gen.DatasourceService_ListSourceOperations_FullMethodName))
	require.NoError(t, check(child, business.SourceOperationMethod))
	require.Error(t, check(child, business.ReconcileSourceMethod))
	read, err := issue(authority.IssueRequest{Binding: "source", Operation: "lookup"})
	require.NoError(t, err)
	require.NoError(t, check(read, gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName))
	require.Error(t, check(read, business.SourceOperationMethod))
	for _, issued := range []authority.Issued{child, read} {
		chain := issued.Context.GetActorChain()
		require.NotEmpty(t, chain)
		granted := chain[len(chain)-1].GetGrantedScopes()
		require.Len(t, granted, 1)
		require.Equal(t, principal, granted[0].GetResourceOwnerId())
		require.Equal(t, []string{source}, granted[0].GetResourceIds())
	}
	_, err = issue(authority.IssueRequest{Binding: "source", Scopes: authority.Scopes{{ResourceKind: kind, ResourceOwnerId: principal, Actions: []string{"read"}, ResourceIds: []string{business.NewIDString()}}}})
	require.Error(t, err)
	revoke()
	require.Error(t, check(child, business.SourceOperationMethod))
	require.Error(t, check(read, gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName))
}
