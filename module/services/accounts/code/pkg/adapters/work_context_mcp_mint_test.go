package adapters

import (
	"context"
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	accountsauth "accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// The accounts half of the MCP module read (the gateway half is
// TestMCPModuleReadThroughTheRealGatewayOnCoreWorkContexts, in auth-gateway; the
// two together, the real gateway in front of this StartTask, are
// TestTheModuleReadThroughTheRealGatewayIsMintedByTheRealStartTask in
// qualification/module-authority).
//
// A consumer's runtime mints a capability for the composed module it declared it
// consumes, forwarding the viewer's credential. What the real StartTask handler
// signs for that request is exactly what the gateway's module route and the
// module itself hold it to: core's encoding, the viewer as owner, their
// organization as tenant, the module as audience, sealed to the organization's
// installation of the module with no execution (a person bears none), and in the
// session the viewer's credential authenticated — never one the request named.
//
// It is read here by a verifier that shares nothing with the issuer but the
// public key and the issuer's live answers: core's Verifier, built field by field
// the way a consuming module builds one.
func TestStartTaskMintsWhatACoreVerifierReadsForAModule(t *testing.T) {
	const confinedSession = "019f6bf7-2222-7222-8222-222222222299"
	previous := service
	svc, err := business.NewService(renewMembershipStore{})
	require.NoError(t, err)
	service = svc
	declareTestAudiences(svc)
	t.Cleanup(func() { service = previous })

	seals := newSealAnswersFake(12)
	server := newCoreTestServer(t, &workContextAuthorityFake{facts: &business.WorkContextAuthorityFacts{OrganizationRevision: 12}}, seals)
	ctx := accountsauth.WithVerifiedSessionIDString(
		stampVerifiedIdentity(context.Background(), renewActorID, renewOrgID, accountsauth.Assurance{}), confinedSession)

	issued, err := server.StartTask(ctx, &gen.StartTaskWorkContextRequest{
		OrgId:           renewOrgID,
		TaskId:          renewTaskID,
		Audience:        "documents",
		TtlSeconds:      300,
		AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "documents", Actions: []string{"read"}}},
	})
	require.NoError(t, err)

	published, err := server.verificationKeys(context.Background())
	require.NoError(t, err)
	consumer := &workcontext.Verifier{
		Issuer:    server.issuer,
		Audience:  "documents",
		Keys:      published,
		Revisions: ownerRevisions{answers: seals, owner: renewActorID},
		Replay:    workcontext.NewMemoryReplayStore(),
		Grants:    noApprovalGrants{},
		Seals:     hostSealSource{answers: seals, tenant: renewOrgID},
	}
	verified, err := consumer.Verify(context.Background(), issued.GetToken())
	require.NoError(t, err)
	claims := verified.Context()
	require.Equal(t, renewActorID, claims.GetOwnerPrincipalId())
	require.Equal(t, business.PrincipalKindHuman, claims.GetOwnerPrincipalKind())
	require.Equal(t, renewOrgID, claims.GetTenantId())
	require.Equal(t, confinedSession, claims.GetSessionId(), "the session the credential authenticated, which the gateway pairs on")
	require.Equal(t, testInstallation("documents"), claims.GetSeal().GetInstallationId())
	require.Empty(t, claims.GetActorChain())
	require.Equal(t, []*basev1.WorkScopeV1{{ResourceKind: "documents", Actions: []string{"read"}}}, claims.GetAuthorityScopes())

	// A module this organization never installed has nothing to seal the
	// capability to, and is minted nothing.
	seals.uninstalled["documents"] = true
	_, err = server.StartTask(ctx, &gen.StartTaskWorkContextRequest{
		OrgId: renewOrgID, TaskId: renewTaskID, Audience: "documents", TtlSeconds: 300,
		AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "documents", Actions: []string{"read"}}},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not installed in this organization")
}

// StartChildSession assigns the session it signs: a session a caller could name
// is one it could name after another credential's, and the gateway pairs a
// confined credential with a capability on the session alone.
// StartInstallationTask is held to the same rule by
// TestStartInstallationTaskAssignsAFreshSessionEachTime.
func TestDerivedSessionsAreAssignedByTheIssuer(t *testing.T) {
	previous := service
	svc, err := business.NewService(renewMembershipStore{})
	require.NoError(t, err)
	service = svc
	declareTestAudiences(svc)
	t.Cleanup(func() { service = previous })

	server := newRenewTestServer(t)
	parent := mintOwnedContext(t, server, renewSession)
	ctx := accountsauth.WithVerifiedSessionIDString(
		stampVerifiedIdentity(context.Background(), renewActorID, renewOrgID, accountsauth.Assurance{}), renewSession)

	first, err := server.StartChildSession(ctx, &gen.StartChildSessionWorkContextRequest{
		OrgId: renewOrgID, ParentWorkContextToken: parent, ActorPrincipalId: renewActorID,
		Audience: "tool.test", TtlSeconds: 60,
		GrantedScopes: []*gen.WorkContextScope{{ResourceKind: "evidence", Actions: []string{"read"}}},
	})
	require.NoError(t, err)
	second, err := server.StartChildSession(ctx, &gen.StartChildSessionWorkContextRequest{
		OrgId: renewOrgID, ParentWorkContextToken: parent, ActorPrincipalId: renewActorID,
		Audience: "tool.test", TtlSeconds: 60,
		GrantedScopes: []*gen.WorkContextScope{{ResourceKind: "evidence", Actions: []string{"read"}}},
	})
	require.NoError(t, err)

	for _, issued := range []*gen.IssuedWorkContext{first, second} {
		require.NotEmpty(t, issued.GetSessionId())
		require.NotEqual(t, renewSession, issued.GetSessionId())
		require.Equal(t, renewSession, issued.GetParentSessionId())
	}
	require.NotEqual(t, first.GetSessionId(), second.GetSessionId(), "each child session is fresh")
}

// StartInstallationTask is a headless mint: no caller session exists to bind, so
// every capability it issues opens a fresh session, assigned by the issuer and
// returned in IssuedWorkContext — never one a request named, and never shared.
func TestStartInstallationTaskAssignsAFreshSessionEachTime(t *testing.T) {
	_, facts, _, _ := sourceReadFixture(t)
	svc, err := business.NewService(&exactRecordStore{})
	require.NoError(t, err)
	svc.SetModuleAuthorityReads(currentModuleAuthority{service: svc}, nil)
	svc.SetModuleCapabilities(nil, nil, business.ModulePrincipalRegistry{business.ModulePrincipalID("rows"): {Prefix: "rows", Resources: []string{"rows"}}})
	service = svc
	declareTestAudiences(svc)
	facts.installationFcts = &business.InstallationAuthorityFacts{
		OwnerPrincipalID:       readOwner,
		OrganizationRevision:   facts.facts.OrganizationRevision,
		OwnerPrincipalRevision: facts.facts.PrincipalRevision,
		Actor: &business.Principal{ID: installAgentID, Kind: business.PrincipalKindAgent,
			AgentIdentifier: "example.test/solution:1.0.0", AllowedAudiences: []string{"rows"}, AllowedScopes: []string{"rows"}},
	}
	mint := func() *gen.IssuedWorkContext {
		issued, err := workContextSingleton.StartInstallationTask(
			metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-codefly-internal-token", "source-read-test-perimeter")),
			&gen.StartInstallationTaskRequest{OrgId: readOrg, InstallationId: installID, TaskId: installTaskID, Audience: "rows",
				AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "rows", Actions: []string{"read"}, ResourceIds: []string{"record-a"}}}})
		require.NoError(t, err)
		return issued
	}
	first, second := mint(), mint()
	for _, issued := range []*gen.IssuedWorkContext{first, second} {
		require.NotEmpty(t, issued.GetSessionId())
		verified, err := workContextSingleton.verifyIssued(context.Background(), issued.GetToken())
		require.NoError(t, err)
		require.Equal(t, issued.GetSessionId(), verified.Context().GetSessionId(), "the session returned is the one signed")
	}
	require.NotEqual(t, first.GetSessionId(), second.GetSessionId(), "each installation capability opens its own session")
}
