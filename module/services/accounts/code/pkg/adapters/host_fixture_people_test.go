package adapters_test

import (
	"context"
	"errors"
	"testing"

	agenttesting "github.com/codefly-dev/core/agents/testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/pkg/adapters"
	"accounts/pkg/auth"
	"accounts/pkg/business"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

type fixtureListingStore struct {
	business.Store
	organization *gen.Organization
	readError    error
	readScope    string
}

func (s *fixtureListingStore) WithOrgTx(ctx context.Context, org string, fn func(context.Context) error) error {
	s.readScope = org
	return fn(ctx)
}

func (s *fixtureListingStore) GetOrganization(_ context.Context, org string) (*gen.Organization, error) {
	if s.readScope != org {
		return nil, errors.New("organization read outside its scope")
	}
	return s.organization, s.readError
}

func (*fixtureListingStore) WithControlPlane(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (*fixtureListingStore) ListTeams(context.Context, string, string) ([]*gen.Team, error) {
	return nil, nil
}

type fixtureListingIdentity struct{ identity *auth.Identity }

func (*fixtureListingIdentity) FixtureTokens() []string { return []string{"fixture-person"} }
func (*fixtureListingIdentity) Validate(context.Context, string) (*auth.Claims, error) {
	return &auth.Claims{Provider: "dev", Subject: "fixture-person"}, nil
}
func (r *fixtureListingIdentity) LookupIdentity(context.Context, *auth.Claims) (*auth.Identity, error) {
	return r.identity, nil
}
func (*fixtureListingIdentity) Resolve(context.Context, *auth.Claims, auth.Intent) (*auth.Identity, error) {
	return nil, errors.New("fixture listing must not sign in")
}

// Exercise the real business projection and generated wire adapter without
// booting a database, a provider, or a service runtime.
func TestHostFixturePeopleCarryCurrentOrganizationNamesOnTheWire(t *testing.T) {
	org := uuid.New()
	store := &fixtureListingStore{organization: &gen.Organization{Id: org.String(), Name: "Example organization"}}
	svc, err := business.NewService(store)
	require.NoError(t, err)
	identity := &fixtureListingIdentity{identity: &auth.Identity{UserID: uuid.New(), OrgID: org, OrgRole: "member", Email: "person@example.com"}}
	svc.SetDevelopmentTokenValidator(identity)
	svc.SetIdentityResolver(identity)
	conn := agenttesting.GRPCConnection(t, func(server grpc.ServiceRegistrar) {
		sessionv1.RegisterSessionServiceServer(server, adapters.NewHostSessionServer(svc))
	})
	client := sessionv1.NewSessionServiceClient(conn)
	for _, name := range []string{"Example organization", "Renamed organization"} {
		store.organization.Name = name
		out, err := client.ListFixturePeople(t.Context(), &sessionv1.ListFixturePeopleRequest{})
		require.NoError(t, err)
		require.Len(t, out.GetPeople(), 1)
		require.Equal(t, org.String(), out.People[0].GetOrganizationId())
		require.Equal(t, name, out.People[0].GetOrganizationDisplayName())
		require.Equal(t, org.String(), store.readScope)
	}
	store.readError = errors.New("organization unavailable")
	out, err := client.ListFixturePeople(t.Context(), &sessionv1.ListFixturePeopleRequest{})
	require.Equal(t, codes.Internal, status.Code(err))
	require.Nil(t, out)
	identity.identity.OrgID = uuid.Nil
	out, err = client.ListFixturePeople(t.Context(), &sessionv1.ListFixturePeopleRequest{})
	require.NoError(t, err)
	require.Empty(t, out.People[0].GetOrganizationDisplayName())
	svc.SetDevelopmentTokenValidator(nil)
	out, err = client.ListFixturePeople(t.Context(), &sessionv1.ListFixturePeopleRequest{})
	require.NoError(t, err)
	require.Empty(t, out.GetPeople())
}

// A host that signs real people in (no development validator wired) serves
// neither fixture membership call: a call with no session is unauthenticated,
// before anything is said of what the host serves, and nothing is ever
// answered OK. The administrator's Unimplemented and a member's refusal are
// held on the real store (testHostTeams).
func TestHostFixtureMembershipCallsAreNotServedWhereRealPeopleSignIn(t *testing.T) {
	svc, err := business.NewService(&fixtureListingStore{})
	require.NoError(t, err)
	conn := agenttesting.GRPCConnection(t, func(server grpc.ServiceRegistrar) {
		sessionv1.RegisterSessionServiceServer(server, adapters.NewHostSessionServer(svc))
	})
	client := sessionv1.NewSessionServiceClient(conn)
	_, err = client.AddFixtureTeamMember(t.Context(), &sessionv1.AddFixtureTeamMemberRequest{TeamId: uuid.NewString(), PersonId: uuid.NewString()})
	require.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
	_, err = client.RemoveFixtureTeamMember(t.Context(), &sessionv1.RemoveFixtureTeamMemberRequest{TeamId: uuid.NewString(), PersonId: uuid.NewString()})
	require.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
}
