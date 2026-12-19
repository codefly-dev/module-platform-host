package adapters

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	accountsauth "accounts/pkg/auth"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	policyv1 "accounts/pkg/gen/saas/policy/v1"
	"accounts/pkg/infra"
)

// How each entry point that mints, derives or decides a person's authority
// treats a session that views as some of its roles. Every method of the
// services that hold such a call is listed with its decision, so a method added
// without one fails this test: the view is never ignored by a path nobody
// thought about.
//
//   - core: decided by the shared authority core, which reads every acting
//     person through their session's role view (authority-core personAs and
//     personOfClaims), so the view holds.
//   - refused: a mint decided by organization RBAC, which a view does not
//     narrow; refused by name in a role view (authorizeOwner, role_view_guard.go).
//   - derives: re-signs or narrows a capability already held, never beyond it,
//     so the view that bounded it still does.
//   - none: mints and decides nothing for a person's session.
const (
	core    = "core"
	refused = "refused"
	derives = "derives"
	none    = "none"
)

var personMintEntryPoints = map[string]map[string]string{
	"WorkContextService": {
		"StartTask": refused, "StartRootSession": refused, "ExchangeAudience": refused, "StartChildSession": refused,
		"RenewWorkContext": derives, "StartInstallationTask": none,
		"CheckAuthorizationRevision": none, "AuthorizeEvidenceRead": none, "ConsumeSingleUse": none, "AdmitWorkloadOperation": none,
		// The gateway's record of a call its hop refused: it mints nothing.
		"RecordHopRefusal": none,
	},
	"AuthorityService": {
		// The core requires a personal session and rejects role views and casts.
		"AppAccess": core, "ChangeAppAccess": core, "IssueForApp": core,
		"Issue": core, "Check": core, "ListResources": core, "Delegate": core, "RevokeDelegation": core, "GetDelegation": core,
		"AttachResource": core, "DetachResource": core, "AuthorizeTransfer": core,
		// The kill switches: the core reads the caller through their
		// session's view (memberAs) and decides whether they administer.
		"Suspend": core, "Resume": core, "ListSuspensions": core,
		"Keys": none, "RegisterAdmissionKey": none,
	},
	"InstallationService": {
		"Current": core, "Install": core, "Review": core, "GrantRole": core, "RevokeRole": core, "ListRoleGrants": core, "List": core, "ListHeld": core,
	},
	"OfferService": {"ListOffers": core, "ReviewOffer": core},
	"SessionService": {"SignIn": none, "Current": none, "End": none, "OpenRoleView": core, "OpenTeamCast": core, "ListCastableTeams": core, "ListFixturePeople": none,
		// Not served by this host: both answer Unimplemented to the
		// administrator they are given to and mint nothing for anybody.
		"AddFixtureTeamMember": none, "RemoveFixtureTeamMember": none},
}

func TestEveryPersonMintEntryPointHonoursOrRefusesARoleView(t *testing.T) {
	for name, desc := range map[string]*grpc.ServiceDesc{
		"WorkContextService": &gen.WorkContextService_ServiceDesc, "AuthorityService": &authorityv1.AuthorityService_ServiceDesc,
		"InstallationService": &installationv1.InstallationService_ServiceDesc, "OfferService": &installationv1.OfferService_ServiceDesc,
		"SessionService": &sessionv1.SessionService_ServiceDesc,
	} {
		decided := personMintEntryPoints[name]
		var served []string
		for _, m := range desc.Methods {
			served = append(served, m.MethodName)
			if decided[m.MethodName] == "" {
				t.Errorf("%s/%s has no decision about a role view: classify it core, refused, derives or none in personMintEntryPoints, and test it if it is refused", name, m.MethodName)
			}
		}
		for method := range decided {
			if !slices.Contains(served, method) {
				t.Errorf("%s/%s is classified but not served: remove it from personMintEntryPoints", name, method)
			}
		}
	}
}

// testRoleViewRefusesOrganizationMints opens a role view for the person person
// calls as, on an installation they hold a role on, then calls each mint
// listed as refused with the view session's bearer.
func testRoleViewRefusesOrganizationMints(t *testing.T, conn grpc.ClientConnInterface, person context.Context, store *infra.PostgresStore) {
	held, err := installationv1.NewInstallationServiceClient(conn).ListHeld(person, &installationv1.ListHeldRequest{OrganizationId: fixtureOrganization})
	require.NoError(t, err)
	require.NotEmpty(t, held.GetInstallations(), "the person holds a role somewhere")
	one := held.GetInstallations()[0]
	view, err := sessionv1.NewSessionServiceClient(conn).OpenRoleView(person, &sessionv1.OpenRoleViewRequest{InstallationId: one.GetInstallation().GetId(), Roles: one.GetRoles()[:1]})
	require.NoError(t, err)
	require.NotEmpty(t, view.GetBearer())
	require.Equal(t, []string{one.GetInstallation().GetId()}, []string{view.GetRoleView()[0].GetInstallationId()}, "the session says what it views")
	viewing := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+view.GetBearer())
	contexts := gen.NewWorkContextServiceClient(conn)

	_, err = contexts.StartTask(viewing, &gen.StartTaskWorkContextRequest{OrgId: fixtureOrganization, TaskId: uuid.NewString(), Audience: "records",
		AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "example-entries", Actions: []string{"read"}}}})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "this session views as")
	require.Contains(t, status.Convert(err).Message(), "use the session the view was opened from")

	// Every accounts operation roleViewAdmits does not name is refused in a view,
	// by name and before its handler runs: API keys, approvals, delegations,
	// installs, platform and member administration. The set is computed from the
	// reviewed policies, so a new operation is refused without being remembered here.
	refusedInView := 0
	for _, policy := range business.RPCPolicies() {
		if !strings.HasPrefix(policy.FullMethod, "/saas.accounts.v1.") || roleViewAdmits(policy.FullMethod, policy, true) ||
			policy.MethodPolicy.GetExposure() != policyv1.Exposure_EXPOSURE_AUTHENTICATED {
			continue // internal operations are reached with a workload credential, never a person's session
		}
		refusedInView++
		err := conn.Invoke(viewing, policy.FullMethod, &emptypb.Empty{}, &emptypb.Empty{})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%s: %v", policy.FullMethod, err)
		require.Contains(t, status.Convert(err).Message(), "this session views as", policy.FullMethod)
	}
	require.Greater(t, refusedInView, 100, "a view refuses most of the accounts surface by default")

	// Switching organisation re-signs the access token for another organisation, and
	// that token would not be a view's: a view refuses it by name rather than
	// trusting the core's session-keyed record to survive it.
	_, err = gen.NewAuthServiceClient(conn).SwitchOrganization(viewing, &gen.SwitchOrganizationRequest{OrganizationId: globexOrganization})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "this session views as")

	testRoleViewHoldsNoOrganizationRole(t, conn, person, viewing)

	// The session it was opened from mints as before, and Current says it views nothing.
	_, err = contexts.StartTask(person, &gen.StartTaskWorkContextRequest{OrgId: fixtureOrganization, TaskId: uuid.NewString(), Audience: "records",
		AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "example-entries", Actions: []string{"read"}}}})
	require.NoError(t, err)
	current, err := sessionv1.NewSessionServiceClient(conn).Current(person, &sessionv1.CurrentRequest{})
	require.NoError(t, err)
	require.Empty(t, current.GetRoleView())

	// A view session is not a client's: it cannot open a view of an impersonating or a forged parent either.
	_, err = sessionv1.NewSessionServiceClient(conn).OpenRoleView(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer not-a-token"),
		&sessionv1.OpenRoleViewRequest{InstallationId: one.GetInstallation().GetId(), Roles: one.GetRoles()[:1]})
	require.Error(t, err)

	// Last: it changes the person's platform role, which ends their sessions.
	testRoleViewHoldsNoPlatformRole(t, conn, person, view, store)
}

// testTeamCastHoldsNothingOfItsPerson casts the administrator person calls as
// onto team, which they do not belong to, and holds the cast to what the host
// itself decides: the session says it is that team alone, and everything the
// host decides by the person's organization or platform role is refused by
// name, as it is in a role view. A cast names a team and may name no role, so a
// gate that asked "does the view name roles" would let all of it through; it
// fails when narrows() forgets the team. What the cast holds at a module is the
// core's, and the conformance suite's teamCast holds it there.
func testTeamCastHoldsNothingOfItsPerson(t *testing.T, conn grpc.ClientConnInterface, person context.Context, team string, store *infra.PostgresStore) {
	sessions, installations := sessionv1.NewSessionServiceClient(conn), installationv1.NewInstallationServiceClient(conn)
	held, err := installations.ListHeld(person, &installationv1.ListHeldRequest{OrganizationId: fixtureOrganization})
	require.NoError(t, err)
	require.NotEmpty(t, held.GetInstallations(), "the person holds a role somewhere")
	one := held.GetInstallations()[0]

	// A team granted nothing is not found, with the reason, never an empty session.
	_, err = sessions.OpenTeamCast(person, &sessionv1.OpenTeamCastRequest{TeamId: team})
	require.Equal(t, codes.NotFound, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "nothing to act as")

	grant := &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: one.GetInstallation().GetId(), Role: one.GetRoles()[0], TeamId: team}
	_, err = installations.GrantRole(person, grant)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = installations.RevokeRole(person, &installationv1.RevokeRoleRequest{OrganizationId: grant.OrganizationId, InstallationId: grant.InstallationId, Role: grant.Role, TeamId: team})
	})
	own, err := sessions.Current(person, &sessionv1.CurrentRequest{})
	require.NoError(t, err)
	require.NotContains(t, own.GetTeamIds(), team, "the administrator is not a member of the team they cast onto")

	cast, err := sessions.OpenTeamCast(person, &sessionv1.OpenTeamCastRequest{TeamId: team})
	require.NoError(t, err)
	require.NotEmpty(t, cast.GetBearer())
	casting := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+cast.GetBearer())
	current, err := sessions.Current(casting, &sessionv1.CurrentRequest{})
	require.NoError(t, err)
	for _, said := range []*sessionv1.Session{cast, current} {
		require.Equal(t, team, said.GetCastTeamId(), "the session says which team it acts as")
		require.Equal(t, []string{team}, said.GetTeamIds(), "and names no team of its person's")
		require.Empty(t, said.GetRoles(), "and no organization role")
	}
	require.Equal(t, own.GetPersonId(), current.GetPersonId(), "it is still the person who is acting")

	_, err = gen.NewWorkContextServiceClient(conn).StartTask(casting, &gen.StartTaskWorkContextRequest{OrgId: fixtureOrganization, TaskId: uuid.NewString(), Audience: "records",
		AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "example-entries", Actions: []string{"read"}}}})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "this session acts as team "+team)
	require.Contains(t, status.Convert(err).Message(), "use the session the cast was opened from")
	for _, policy := range business.RPCPolicies() {
		if !strings.HasPrefix(policy.FullMethod, "/saas.accounts.v1.") || roleViewAdmits(policy.FullMethod, policy, true) ||
			policy.MethodPolicy.GetExposure() != policyv1.Exposure_EXPOSURE_AUTHENTICATED {
			continue
		}
		err := conn.Invoke(casting, policy.FullMethod, &emptypb.Empty{}, &emptypb.Empty{})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%s: %v", policy.FullMethod, err)
		require.Contains(t, status.Convert(err).Message(), "acts as team", policy.FullMethod)
	}
	_, err = gen.NewInvitationServiceClient(conn).ListInvitations(casting, &gen.ListInvitationsRequest{OrgId: fixtureOrganization})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "an administrator cast onto a team lists no invitation: %v", err)
	require.Contains(t, status.Convert(err).Message(), "acts as team")
	// A cast is never recast, and the session it was opened from is untouched.
	_, err = sessions.OpenTeamCast(casting, &sessionv1.OpenTeamCastRequest{TeamId: team})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Contains(t, status.Convert(err).Message(), "already cast")
	_, err = gen.NewInvitationServiceClient(conn).ListInvitations(person, &gen.ListInvitationsRequest{OrgId: fixtureOrganization})
	require.NoError(t, err, "the session the cast was opened from administers as before")

	// Last: it changes the person's platform role, which ends their sessions.
	testRoleViewHoldsNoPlatformRole(t, conn, person, cast, store)
}

// The closed list of what a view may do must stay true to the descriptors: every
// named write is a real, resolvable, non-restricted operation, every admitted
// operation that is not a declared read is on the list, and nothing admitted as a
// read has the name of a mutation (a mislabelled descriptor would otherwise open
// a hole for ever).
func TestRoleViewAdmitsOnlyReadsLoginFlowsAndNamedPersonWrites(t *testing.T) {
	mutating := regexp.MustCompile(`^(Create|Update|Delete|Decide|Install|Uninstall|Grant|Revoke|Add|Remove|Set|Enable|Disable|Share|Transfer|Narrow|Accept|Register|Put|Upsert|Sync|Start|Issue|Rotate|Reset|Mint|Approve|Request)`)
	for short := range roleViewWrites {
		policy, ok := business.LookupRPCPolicy("/saas.accounts.v1." + short)
		require.True(t, ok, "%s is on roleViewWrites but is not an accounts operation", short)
		require.False(t, business.ImpersonationForbidden(policy), "%s is on roleViewWrites but is a restricted operation", short)
	}
	for short := range roleViewReadsThatWrite {
		_, ok := business.LookupRPCPolicy("/saas.accounts.v1." + short)
		require.True(t, ok, "%s is on roleViewReadsThatWrite but is not an accounts operation", short)
	}
	for _, policy := range business.RPCPolicies() {
		if !strings.HasPrefix(policy.FullMethod, "/saas.accounts.v1.") || !roleViewAdmits(policy.FullMethod, policy, true) {
			continue
		}
		short := strings.TrimPrefix(policy.FullMethod, "/saas.accounts.v1.")
		if roleViewWrites[short] || policy.MethodPolicy.GetRateLimit() != policyv1.RateLimitClass_RATE_LIMIT_CLASS_STANDARD_READ {
			continue // login flows carry no session authority; named writes are on the list
		}
		name := short[strings.LastIndex(short, "/")+1:]
		require.False(t, mutating.MatchString(name),
			"%s is admitted in a role view as a read or login flow but is named like a mutation: fix its descriptor, or add it to roleViewReadsThatWrite", short)
	}
}

// testRoleViewHoldsNoPlatformRole gives the person a platform role, as a platform
// administrator holds one, and asserts the lookup every platform gate shares
// (platformRole) returns it from the session the view was opened from and
// nothing from the view; then that a core that cannot be read answers an error
// rather than the stored role. It fails when platformRole ignores the view.
func testRoleViewHoldsNoPlatformRole(t *testing.T, conn grpc.ClientConnInterface, person context.Context, view *sessionv1.Session, store *infra.PostgresStore) {
	t.Helper()
	ctx := context.Background()
	personID := view.GetPersonId()
	// The session the view was opened from is read before the role changes: a
	// platform role granted or revoked ends the person's sessions (the
	// invalidation trigger revokes their rows), and an ended session is
	// unauthenticated wherever one is read. The lookups below are made as the
	// two sessions' verified identities, which is what every platform gate reads.
	parent, err := sessionv1.NewSessionServiceClient(conn).Current(person, &sessionv1.CurrentRequest{})
	require.NoError(t, err)
	require.NoError(t, store.WithControlPlane(ctx, func(ctx context.Context) error {
		return store.GrantPlatformRole(ctx, personID, "super_admin", personID)
	}))
	t.Cleanup(func() {
		_ = store.WithControlPlane(context.Background(), func(ctx context.Context) error { return store.RevokePlatformRole(ctx, personID) })
	})

	identityOf := func(base context.Context, session string) context.Context {
		sessionID, err := uuid.Parse(session)
		require.NoError(t, err)
		subject, err := uuid.Parse(personID)
		require.NoError(t, err)
		return accountsauth.WithVerifiedRequestIdentity(base, accountsauth.RequestIdentity{RealActor: subject, EffectiveSubject: subject, SessionID: sessionID})
	}

	outside, err := platformRole(identityOf(ctx, parent.GetSessionId()), personID)
	require.NoError(t, err)
	require.Equal(t, "super_admin", outside, "outside the view the person keeps the role they hold")

	inside, err := platformRole(identityOf(ctx, view.GetSessionId()), personID)
	require.NoError(t, err)
	require.Empty(t, inside, "inside the view the role is empty, whatever the store says")

	unreadable, cancel := context.WithCancel(ctx)
	cancel()
	role, err := platformRole(identityOf(unreadable, view.GetSessionId()), personID)
	require.Error(t, err, "a core that cannot be read is an error, never the stored role")
	require.Empty(t, role)
}

// testRoleViewHoldsNoOrganizationRole: the person is an organization administrator.
// Outside the view they list the organization's invitations and installations;
// inside it they are a viewer and read what a viewer reads. These reads are
// admitted in a view (they are declared reads) and are decided by the person's
// organization role, so before the view cleared that role an administrator
// "viewing as a viewer" saw what no viewer can. It fails when requireOrgAdmin
// ignores the view.
func testRoleViewHoldsNoOrganizationRole(t *testing.T, conn grpc.ClientConnInterface, person, viewing context.Context) {
	t.Helper()
	invitations := gen.NewInvitationServiceClient(conn)
	installations := gen.NewInstallationServiceClient(conn)
	usage := gen.NewUsageServiceClient(conn)

	_, err := invitations.ListInvitations(person, &gen.ListInvitationsRequest{OrgId: fixtureOrganization})
	require.NoError(t, err, "outside the view the administrator lists the organization's invitations")
	_, err = installations.ListOrganizationInstallations(person, &gen.ListOrganizationInstallationsRequest{OrgId: fixtureOrganization})
	require.NoError(t, err, "outside the view the administrator lists the organization's installations")

	_, err = invitations.ListInvitations(viewing, &gen.ListInvitationsRequest{OrgId: fixtureOrganization})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "inside the view: %v", err)
	require.Contains(t, status.Convert(err).Message(), "views as")
	_, err = installations.ListOrganizationInstallations(viewing, &gen.ListOrganizationInstallationsRequest{OrgId: fixtureOrganization})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "inside the view: %v", err)
	require.Contains(t, status.Convert(err).Message(), "views as")

	// requireOrgPermission (usage): refused inside the view, by the view. The fixture
	// administrator holds no RBAC assignment for entitlements, so there is no
	// outside-the-view pass to assert here; the message is the proof, because the
	// permission check's own refusal does not say the session views.
	_, err = usage.GetUsage(viewing, &gen.GetUsageRequest{OrganizationId: fixtureOrganization, Meter: "unknown_meter"})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "inside the view: %v", err)
	require.Contains(t, status.Convert(err).Message(), "views as")
}
