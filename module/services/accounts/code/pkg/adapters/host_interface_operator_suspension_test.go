package adapters

// The host's operator and the authority's kill switches, through the
// operator's real entry point: PlatformAdminService.SuspendAuthoritySubject,
// ResumeAuthoritySubject and ListAuthoritySuspensions, called over the Connect
// listener by a platform super_admin holding a recent second factor. The
// suite's operator hooks (conformance.SuspensionCase) are this path, and the
// cases below are what this host holds beyond the suite: who may use it, what
// a suspended administrator is refused, and that lifting restores it.

import (
	"context"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// The operator of the harness's fixture: a platform super_admin who is a
// member of no organisation (so suspending an organisation never locks the
// operator out of lifting it), signed in with a second factor.
const (
	conformanceOperatorToken = "fixture-operator"
	conformanceOperatorID    = "00000000-0000-7000-8000-0000000000e7"
)

var operatorSubjectKinds = map[string]gen.AuthoritySuspensionSubjectKind{
	"person":       gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_PERSON,
	"organization": gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_ORGANIZATION,
	"agent":        gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_AGENT,
	"installation": gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_INSTALLATION,
}

// operatorSurface is the operator's entry point as a client of it.
type operatorSurface struct {
	conn grpc.ClientConnInterface
}

// signedIn is ctx bearing a session the fixture token opens now. The operator
// signs in for each act: a kill switch asks for a recent second factor, and a
// suite that runs for longer than that window would outlive one sign-in.
func (o operatorSurface) signedIn(ctx context.Context, token string) (context.Context, error) {
	sess, err := sessionv1.NewSessionServiceClient(o.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
	if err != nil {
		return nil, err
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+sess.GetBearer()), nil
}

func (o operatorSurface) suspend(ctx context.Context, token string, subject *gen.AuthoritySuspensionSubject, reason string) (*gen.AuthoritySuspension, error) {
	as, err := o.signedIn(ctx, token)
	if err != nil {
		return nil, err
	}
	return gen.NewPlatformAdminServiceClient(o.conn).SuspendAuthoritySubject(as, &gen.SuspendAuthoritySubjectRequest{Subject: subject, Reason: reason})
}

func (o operatorSurface) resume(ctx context.Context, token string, subject *gen.AuthoritySuspensionSubject, reason string) (*gen.AuthoritySuspension, error) {
	as, err := o.signedIn(ctx, token)
	if err != nil {
		return nil, err
	}
	return gen.NewPlatformAdminServiceClient(o.conn).ResumeAuthoritySubject(as, &gen.ResumeAuthoritySubjectRequest{Subject: subject, Reason: reason})
}

// suspensionCase is the suite's operator: every suspension it places and
// lifts goes through the operator's RPCs, as the fixture's operator.
func (o operatorSurface) suspensionCase() *conformance.SuspensionCase {
	subject := func(s conformance.SuspensionSubject) *gen.AuthoritySuspensionSubject {
		return &gen.AuthoritySuspensionSubject{Kind: operatorSubjectKinds[s.Kind], Id: s.ID, OrganizationId: s.Organization}
	}
	return &conformance.SuspensionCase{
		Suspend: func(ctx context.Context, s conformance.SuspensionSubject, reason string) error {
			_, err := o.suspend(ctx, conformanceOperatorToken, subject(s), reason)
			return err
		},
		Resume: func(ctx context.Context, s conformance.SuspensionSubject, reason string) error {
			_, err := o.resume(ctx, conformanceOperatorToken, subject(s), reason)
			return err
		},
	}
}

// testHostOperatorSuspension holds the operator's entry point end to end.
func testHostOperatorSuspension(t *testing.T, ctx context.Context, conn grpc.ClientConnInterface, store *infra.PostgresStore) {
	t.Helper()
	o := operatorSurface{conn: conn}
	client := authorityv1.NewAuthorityServiceClient(conn)
	sessions := sessionv1.NewSessionServiceClient(conn)
	alice := &gen.AuthoritySuspensionSubject{Kind: gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_PERSON, Id: conformanceAlice, OrganizationId: fixtureOrganization}
	const why = "the operator's reason, never told to the refused caller"
	entries := []*authorityv1.WorkScopeV1{{ResourceKind: "example-entries", Actions: []string{"read"}}}
	issue := func(ctx context.Context) (string, error) {
		out, err := client.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records", Scopes: entries})
		return out.GetToken(), err
	}
	journalled := func(event business.EventType, suspension string) (actor string, count int) {
		require.NoError(t, store.WithControlPlane(ctx, func(ctx context.Context) error {
			rows, err := storetx.Tx(ctx).Query(ctx, `SELECT COALESCE(actor_id::text, '') FROM public.audit_events WHERE event_type = $1 AND payload->>'suspension' = $2`, string(event), suspension)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				count++
				if err := rows.Scan(&actor); err != nil {
					return err
				}
			}
			return rows.Err()
		}))
		return actor, count
	}

	t.Run("only a platform super_admin with a recent second factor reaches the operator's kill switches", func(t *testing.T) {
		// An organisation's administrator is no operator, whatever they administer.
		_, err := o.suspend(ctx, "fixture-alex", alice, why)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		_, err = o.resume(ctx, "fixture-alex", alice, why)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		as, err := o.signedIn(ctx, "fixture-alex")
		require.NoError(t, err)
		_, err = gen.NewPlatformAdminServiceClient(conn).ListAuthoritySuspensions(as, &gen.ListAuthoritySuspensionsRequest{})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		// A platform super_admin whose session holds no second factor is
		// refused the switch, and still reads the history.
		_, err = o.suspend(ctx, "dev-admin", alice, why)
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
		require.Contains(t, status.Convert(err).Message(), "mfa_required")
		as, err = o.signedIn(ctx, "dev-admin")
		require.NoError(t, err)
		_, err = gen.NewPlatformAdminServiceClient(conn).ListAuthoritySuspensions(as, &gen.ListAuthoritySuspensionsRequest{})
		require.NoError(t, err)
		// Nobody signed out reaches it.
		_, err = gen.NewPlatformAdminServiceClient(conn).SuspendAuthoritySubject(ctx, &gen.SuspendAuthoritySubjectRequest{Subject: alice, Reason: why})
		require.Equal(t, codes.Unauthenticated, status.Code(err), "%v", err)
		// A suspension states what it stops and why.
		_, err = o.suspend(ctx, conformanceOperatorToken, alice, "")
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		_, err = o.suspend(ctx, conformanceOperatorToken, &gen.AuthoritySuspensionSubject{Id: conformanceAlice, OrganizationId: fixtureOrganization}, why)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		// Nothing was suspended by any of it.
		_, err = sessions.SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-alice"})
		require.NoError(t, err)
	})

	t.Run("an administrator the operator suspends is refused at sign-in and at every check, and lifting restores them", func(t *testing.T) {
		// Alice administers Acme and administers records. Before: she signs
		// in, is issued a capability at records, and it checks.
		before, err := o.signedIn(ctx, "dev-alice")
		require.NoError(t, err)
		token, err := issue(before)
		require.NoError(t, err)
		_, err = client.Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: "records"})
		require.NoError(t, err)

		// accounts' own Authenticate, which is what a browser calls.
		authenticate := func() (*gen.AuthenticateResponse, error) {
			return gen.NewAuthServiceClient(conn).Authenticate(ctx, &gen.AuthenticateRequest{Provider: "email",
				Authentication: &gen.AuthenticateRequest_Fixture{Fixture: &gen.FixtureAuthentication{Token: "dev-alice"}}})
		}
		signed, err := authenticate()
		require.NoError(t, err)
		require.NotEmpty(t, signed.GetAccessToken())

		placed, err := o.suspend(ctx, conformanceOperatorToken, alice, why)
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = o.resume(context.WithoutCancel(ctx), conformanceOperatorToken, alice, "cleanup") })
		require.True(t, placed.GetStanding())
		require.True(t, placed.GetSuspendedByHost(), "the operator's suspension is the host's")
		require.Equal(t, conformanceOperatorID, placed.GetSuspendedBy(), "the suspension names the administrator who acted")
		require.Equal(t, why, placed.GetReason())
		actor, rows := journalled(business.EventAuthoritySuspensionPlaced, placed.GetSuspensionId())
		require.Equal(t, 1, rows, "the suspension is journalled once")
		require.Equal(t, conformanceOperatorID, actor, "the journal names the operator")

		refused := func(what string, err error) {
			t.Helper()
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%s: %v", what, err)
			require.NotContains(t, status.Convert(err).Message(), why, "%s: the refusal never tells why", what)
		}
		// Sign-in, through the host interface and through accounts' own
		// Authenticate.
		_, err = sessions.SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-alice"})
		refused("sign-in", err)
		// accounts' own Authenticate answers every refused sign-in alike, as
		// it answers a wrong credential: no session, and nothing of why.
		_, err = authenticate()
		require.Equal(t, codes.Unauthenticated, status.Code(err), "Authenticate: %v", err)
		require.NotContains(t, status.Convert(err).Message(), "suspended")
		// The capability she was issued before no longer checks, and the
		// session she already holds is issued nothing.
		_, err = client.Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: "records"})
		refused("Check", err)
		require.Contains(t, status.Convert(err).Message(), "suspended: ")
		_, err = issue(before)
		refused("Issue", err)
		// Placing it again is refused by name, and her organisation's other
		// administrator cannot undo what the operator placed.
		_, err = o.suspend(ctx, conformanceOperatorToken, alice, why)
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
		alex, err := o.signedIn(ctx, "fixture-alex")
		require.NoError(t, err)
		_, err = client.Resume(alex, &authorityv1.ResumeRequest{Subject: &authorityv1.SuspensionSubject{
			Kind: authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_PERSON, Id: conformanceAlice, OrganizationId: fixtureOrganization}})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		// The operator reads it standing, among Acme's and among every one.
		as, err := o.signedIn(ctx, conformanceOperatorToken)
		require.NoError(t, err)
		for _, organization := range []string{fixtureOrganization, ""} {
			listed, err := gen.NewPlatformAdminServiceClient(conn).ListAuthoritySuspensions(as, &gen.ListAuthoritySuspensionsRequest{OrganizationId: organization})
			require.NoError(t, err)
			var standing bool
			for _, su := range listed.GetSuspensions() {
				standing = standing || (su.GetSuspensionId() == placed.GetSuspensionId() && su.GetStanding())
			}
			require.True(t, standing, "suspension %s is listed standing at %q", placed.GetSuspensionId(), organization)
		}

		lifted, err := o.resume(ctx, conformanceOperatorToken, alice, "the account is hers again")
		require.NoError(t, err)
		require.False(t, lifted.GetStanding())
		require.Equal(t, placed.GetSuspensionId(), lifted.GetSuspensionId())
		require.Equal(t, conformanceOperatorID, lifted.GetResumedBy())
		require.True(t, lifted.GetResumedByHost())
		actor, rows = journalled(business.EventAuthoritySuspensionLifted, placed.GetSuspensionId())
		require.Equal(t, 1, rows, "the lift is journalled once")
		require.Equal(t, conformanceOperatorID, actor)
		// Restored: she signs in, what she held checks again, and she is
		// issued anew.
		after, err := o.signedIn(ctx, "dev-alice")
		require.NoError(t, err)
		signed, err = authenticate()
		require.NoError(t, err)
		require.NotEmpty(t, signed.GetAccessToken())
		_, err = client.Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: "records"})
		require.NoError(t, err, "the capability issued before the suspension checks again")
		_, err = issue(after)
		require.NoError(t, err)
		_, err = issue(before)
		require.NoError(t, err, "the session she held is hers again")
		// Lifting what does not stand is answered by name.
		_, err = o.resume(ctx, conformanceOperatorToken, alice, "again")
		require.Error(t, err)
	})

	t.Run("the operator alone suspends an organisation: its people are refused at sign-in until it is lifted", func(t *testing.T) {
		globex := &gen.AuthoritySuspensionSubject{Kind: gen.AuthoritySuspensionSubjectKind_AUTHORITY_SUSPENSION_SUBJECT_KIND_ORGANIZATION, Id: globexOrganization, OrganizationId: globexOrganization}
		// Its own administrator cannot, over the authority interface.
		zoe, err := o.signedIn(ctx, "fixture-zoe")
		require.NoError(t, err)
		_, err = client.Suspend(zoe, &authorityv1.SuspendRequest{Reason: why, Subject: &authorityv1.SuspensionSubject{
			Kind: authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_ORGANIZATION, Id: globexOrganization, OrganizationId: globexOrganization}})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)

		_, err = o.suspend(ctx, conformanceOperatorToken, globex, why)
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = o.resume(context.WithoutCancel(ctx), conformanceOperatorToken, globex, "cleanup") })
		for _, token := range []string{"fixture-zoe", "fixture-omar"} {
			_, err = sessions.SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
			require.Equal(t, codes.PermissionDenied, status.Code(err), "%s: %v", token, err)
		}
		// Another organisation's people are untouched, and so is the operator.
		_, err = sessions.SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "fixture-alex"})
		require.NoError(t, err)
		_, err = o.resume(ctx, conformanceOperatorToken, globex, "lifted")
		require.NoError(t, err)
		for _, token := range []string{"fixture-zoe", "fixture-omar"} {
			_, err = sessions.SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
			require.NoError(t, err, token)
		}
	})
}
