//go:build meshproof && !pure

package business_test

import (
	"net/http/httptest"
	"testing"

	"accounts/pkg/adapters"
	"accounts/pkg/auth"
	"accounts/pkg/business"
	"accounts/pkg/datasource/connector/connectortest"
	"accounts/pkg/datasource/operations"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/gen/saas/accounts/v1/accountsv1connect"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	"github.com/stretchr/testify/require"
)

// A decision ID correlates audit records. Even a real allow must never
// authenticate a direct request to the datasource owner.
func TestMeshDecisionIDCannotAuthenticateDatasourceRead(t *testing.T) {
	org, source, _, issue, revoke := sourceOperationCallerWith(t, func(owner, org string) string {
		id, _ := provisionMeshSource(t, owner, org)
		return id
	})
	read, err := issue(authority.IssueRequest{Binding: "source", Operation: "lookup"})
	require.NoError(t, err)
	owner := read.Context.GetOwnerPrincipalId()
	ctx := auth.WithVerifiedDatabaseIdentity(testCtx, owner, org)
	ops, err := testService.ListSourceOperations(ctx, business.SourceHolderFor(owner, ""), owner, org, source)
	require.NoError(t, err)
	require.Len(t, ops, 1)
	require.Equal(t, connectortest.OperationDeclaration().Name, ops[0].Name)

	const method = gen.DatasourceService_ListSourceOperations_FullMethodName
	id, allow, err := testService.CheckMeshMethod(testCtx, read.Token, business.SourceOperationAudience, method)
	require.NoError(t, err)
	require.True(t, allow)
	require.NotEmpty(t, id)

	keyID, key := hostSigningKey(t)
	handler := adapters.MeshDatasourceHandler(t, testService, adapters.WorkContextAuthorityConfiguration{
		Issuer: "https://accounts.example.test", KeyID: keyID, PrivateKey: key, Authority: testStore, Seals: testService, Keys: testService,
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := accountsv1connect.NewDatasourceServiceClient(server.Client(), server.URL)
	list := func(decisionID, token string) error {
		req := connect.NewRequest(&gen.ListSourceOperationsRequest{OrgId: org, SourceId: source})
		if decisionID != "" {
			req.Header().Set("x-accounts-decision-id", decisionID)
		}
		if token != "" {
			req.Header().Set(carrier.HeaderName, token)
		}
		_, err := client.ListSourceOperations(testCtx, req)
		return err
	}
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(list(id, "")))

	// The solution exists only in Authority Core. A decision ID cannot
	// stand in for an installation held by the owner's verifier.
	installation := read.Context.GetSeal().GetInstallationId()
	require.NotEmpty(t, installation)
	_, err = testStore.WorkContextHeldInstallation(testCtx, org, owner, installation)
	require.ErrorIs(t, err, business.ErrWorkContextSealUnheld)
	for _, decisionID := range []string{"", id} {
		err = list(decisionID, read.Token)
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		require.ErrorContains(t, err, "sealed to installation")
	}

	revoke()
	_, verified, err := business.VerifyMeshMethodForTest(testService, testCtx, read.Token, business.SourceOperationAudience, method)
	require.NoError(t, err)
	require.Nil(t, verified)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(list(id, "")))
}

// Exercise the receiver below the transport interceptor. No request
// headers or client-supplied identity enter this path.
func TestMeshVerifiedDatasourceReadStillRequiresSourceAccess(t *testing.T) {
	var grant *gen.ScopeGrant
	org, source, principal, issue, _ := sourceOperationCallerWith(t, func(owner, org string) string {
		var id string
		id, grant = provisionMeshSource(t, owner, org)
		return id
	})
	read, err := issue(authority.IssueRequest{Binding: "source", Operation: "lookup"})
	require.NoError(t, err)
	const method = gen.DatasourceService_ListSourceOperations_FullMethodName
	check := func(tenant, resource string) (*gen.ListSourceOperationsResponse, error) {
		t.Helper()
		decision, verified, err := business.VerifyMeshMethodForTest(testService, testCtx, read.Token, business.SourceOperationAudience, method)
		require.NoError(t, err)
		require.NotNil(t, verified)
		require.Equal(t, "admitted", meshMethodRecords(t, org, business.SourceOperationAudience, method)[decision])
		return adapters.ReadMeshSourceForTest(t, testCtx, testService, verified, principal, &gen.ListSourceOperationsRequest{OrgId: tenant, SourceId: resource})
	}
	svc, writer := meshAuditService(t)
	writer.fail.Store(true)
	_, verified, err := business.VerifyMeshMethodForTest(svc, testCtx, read.Token, business.SourceOperationAudience, method)
	require.ErrorIs(t, err, business.ErrAuthorityDecisionUnrecorded)
	require.Nil(t, verified)
	require.Equal(t, int32(1), writer.blocked.Load())

	result, err := check(org, source)
	require.NoError(t, err)
	require.Len(t, result.Operations, 1)
	require.Equal(t, connectortest.OperationDeclaration().Name, result.Operations[0].Name)
	_, err = check(org, business.NewIDString())
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	require.ErrorContains(t, err, "source scope required")
	_, err = check(business.NewIDString(), source)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	require.ErrorContains(t, err, "source tenant mismatch")

	// Remove the source grant between admission and dispatch. Even a
	// successful method check cannot replace the live data boundary.
	_, verified, err = business.VerifyMeshMethodForTest(testService, testCtx, read.Token, business.SourceOperationAudience, method)
	require.NoError(t, err)
	require.NotNil(t, verified)
	owner := verified.Context().GetOwnerPrincipalId()
	ctx := auth.WithVerifiedDatabaseIdentity(testCtx, owner, org)
	require.NoError(t, testService.RevokeScope(ctx, owner, &gen.RevokeScopeRequest{
		OrgId: org, SubjectId: owner, SubjectKind: gen.SubjectKind_SUBJECT_KIND_PRINCIPAL,
		ScopePath: grant.ScopePath, RoleId: grant.RoleId,
	}))
	_, err = adapters.ReadMeshSourceForTest(t, testCtx, testService, verified, principal, &gen.ListSourceOperationsRequest{OrgId: org, SourceId: source})
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	require.ErrorContains(t, err, "source permission required")
}

func provisionMeshSource(t *testing.T, owner, org string) (string, *gen.ScopeGrant) {
	t.Helper()
	decl := connectortest.OperationDeclaration()
	svc, _ := realOAuthService(t)
	src, err := svc.AddSource(testCtx, owner, business.AddSourceInput{
		OrgID: org, Provider: business.DatasourceProviderAPI, CollectionLabel: "Acme",
		Credential: randomCredential(t), API: apiConfig(),
	})
	require.NoError(t, err)
	ctx := auth.WithVerifiedDatabaseIdentity(testCtx, owner, org)
	grant := grantOperationBoundary(t, ctx, owner, org, src.BoundaryNodeID)
	_, err = svc.DeclareSourceOperations(ctx, owner, org, src.ID, []operations.Declaration{decl})
	require.NoError(t, err)
	return src.ID, grant
}

func TestMeshOrdinaryModuleConsentDoesNotGrantPersonAccess(t *testing.T) {
	clearData(t)
	withAuthorityCore(t)
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	alias := uniqueAlias("source-reader")
	owner, org := mustUserAndOrg(t, testCtx, alias+"@example.test", alias, "Source Reader")
	source, _ := provisionMeshSource(t, owner, org)
	target := declarePresenceAt(t, alias, business.SolutionDeclaredKindModule)
	const kind = business.SourceOperationResourceKind
	const audience = business.SourceOperationAudience
	ids := []string{source}
	actions := []string{"read"}
	registry := testService.ModulePrincipals()
	principal := business.ModulePrincipalID(alias)
	grant := registry[principal]
	grant.OperationAudiences = map[string]business.ModuleOperationAudience{
		"source": {Audience: audience, DelegationMode: business.DelegationModeModuleActor,
			InvokeScopes: []business.ModuleOperationScope{{ResourceKind: kind, Actions: actions, ResourceIDs: ids}}},
	}
	registry[principal] = grant
	testService.SetModulePrincipals(registry)
	_, err = core.ApplyModule(testCtx, domain.Module{
		Name: alias, Principal: alias, Kind: domain.KindModule, Generation: 1, OwnerAware: true,
		Bindings: map[string]domain.Binding{"source": {ID: "source", Audience: audience,
			InvokeScopes: authority.Scopes{{ResourceKind: kind, Actions: actions, ResourceIds: ids}}}},
	})
	require.NoError(t, err)
	scope := business.FullInstallationScope(grant)
	installed, err := testService.InstallSolution(testCtx, owner, &business.InstallSolutionParams{
		OrgID: org, TargetID: target, AgentIdentifier: "acme.example/reader:1.0.0", RootScopeLabel: alias,
		RoleID: seedInstallableRole(t, testCtx, org), Scope: &scope,
	})
	require.NoError(t, err)
	require.Equal(t, gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE, installed.GetStatus())
	_, err = testStore.WorkContextHeldInstallation(testCtx, org, owner, installed.GetId())
	require.NoError(t, err)
	// The administrator installed a binding. Neither it nor the host's
	// datasource method policy grants this person a role.
	parent, err := core.IssueForPerson(testCtx, authority.Person{ID: owner, Organization: org},
		authority.IssueRequest{Audience: alias, Binding: "source"})
	require.ErrorContains(t, err, `holds nothing under operation binding "source"`)
	require.Empty(t, parent.Token)
}
