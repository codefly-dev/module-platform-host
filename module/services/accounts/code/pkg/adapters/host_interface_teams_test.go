package adapters

// Teams on this host, beyond the shared suite. The suite states what a team's
// role gives and when it stops; these cases hold this host's own store to it
// where the suite cannot look: a membership change that ends the member's
// capabilities and nobody else's, one that races an issuance, the one
// transaction a membership row and the person's epoch change in, a cast kept
// in Postgres, a module's hop on a member's chain, and two organisations'
// teams sharing one database. They run on the conformance harness's host,
// over the same Postgres, on a cast, teams, a solution and a store of their
// own.

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// The teams cast, in the harness's fixture.
const (
	teamsRacer    = "00000000-0000-7000-8000-0000000000f6"
	teamsStayer   = "00000000-0000-7000-8000-0000000000f7"
	teamsCaster   = "00000000-0000-7000-8000-0000000000f8"
	teamsSolution = "teams-probe"
	teamsKind     = "teams-probe.item"
	// The module the probe reaches through its "rows" binding, and its kind.
	teamsStore   = "teams-probe-store"
	teamsRowKind = "teams-probe-store.row"
	teamsBinding = "rows"
)

type teamsHarness struct {
	conn   grpc.ClientConnInterface
	svc    *business.Service
	core   *authority.Service
	store  *infra.PostgresStore
	signer *solutionhost.InMemorySigner
	// credential is the credential a workload of the named module presents,
	// and installModule an administrator of each fixture organisation
	// installing a delivered module there.
	credential    func(string) string
	installModule func(context.Context, string) error
	// widen holds every membership write of the harness's store in pause,
	// inside its transaction, until restore is called
	// (host_interface_membership_seam_test.go).
	widen func(pause func()) (restore func())
}

// membershipRace is what the issuers of one raceMembershipChange were issued:
// the capabilities at the probe, the probe's hops on them, and how many times
// the change was held open.
type membershipRace struct {
	roots, children []string
	paused          int
	// held is how many times the issuers asked while the change was held open.
	held int64
}

// raceMembershipChange runs change, a membership change of the person member
// is signed in as, while eight issuers are issued capabilities for them and
// hop on each. The change starts only once every issuer has been issued, and
// the issuers outlast it. Widened, the change is held open at the membership
// seam (after its write, inside its transaction) until the issuers have asked
// again several times each, so an issuance lands inside the change every
// time. An issuance that fails answers PermissionDenied, Aborted or
// Unavailable; a host shedding load (ResourceExhausted) is waited out.
func (h teamsHarness) raceMembershipChange(t *testing.T, ctx, member context.Context, change func() error, widened bool) membershipRace {
	t.Helper()
	const issuers = 8
	var mu sync.Mutex
	var race membershipRace
	var attempts atomic.Int64
	more := func(n int64) {
		until, deadline := attempts.Load()+n, time.Now().Add(2*time.Second)
		for attempts.Load() < until && time.Now().Before(deadline) {
			time.Sleep(200 * time.Microsecond)
		}
	}
	again := func(what string, err error) bool {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.Aborted, codes.Unavailable:
			return true
		case codes.ResourceExhausted:
			time.Sleep(5 * time.Millisecond)
			return true
		}
		t.Errorf("%s racing the membership change answered %v: a failed issuance answers PermissionDenied, Aborted or Unavailable", what, err)
		return false
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range issuers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				root, err := h.issue(member)
				if err != nil {
					attempts.Add(1)
					if !again("an issuance", err) {
						return
					}
					continue
				}
				child, err := h.hop(ctx, root)
				attempts.Add(1)
				mu.Lock()
				race.roots = append(race.roots, root)
				if err == nil {
					race.children = append(race.children, child)
				}
				mu.Unlock()
				if err != nil && !again("the probe's hop", err) {
					return
				}
			}
		}()
	}
	issued := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(race.children)
	}
	for deadline := time.Now().Add(30 * time.Second); issued() < 2*issuers && time.Now().Before(deadline) && !t.Failed(); {
		time.Sleep(200 * time.Microsecond)
	}
	before := issued()
	restore := func() {}
	var paused, held atomic.Int64
	if widened {
		restore = h.widen(func() {
			paused.Add(1)
			from := attempts.Load()
			more(4 * issuers)
			held.Add(attempts.Load() - from)
		})
	}
	err := change()
	restore()
	more(2 * issuers)
	close(stop)
	wg.Wait()
	require.NoError(t, err, "the membership change")
	require.GreaterOrEqual(t, before, 2*issuers, "capabilities were issued before the change started, or the race was not run")
	race.paused, race.held = int(paused.Load()), held.Load()
	return race
}

func (h teamsHarness) signIn(t *testing.T, ctx context.Context, token string) (context.Context, *sessionv1.Session) {
	t.Helper()
	sess, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
	require.NoError(t, err, "sign in %s", token)
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+sess.GetBearer()), sess
}

// issue asks, as the session in ctx, for everything it holds at the probe.
func (h teamsHarness) issue(ctx context.Context) (string, error) {
	out, err := authorityv1.NewAuthorityServiceClient(h.conn).Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: teamsSolution})
	return out.GetToken(), err
}

func (h teamsHarness) check(ctx context.Context, token string) (*authorityv1.CheckResponse, error) {
	return authorityv1.NewAuthorityServiceClient(h.conn).Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: teamsSolution})
}

// hop is the probe's own workload acting on parent, a capability a person
// was issued at the probe, through the probe's binding to its store.
func (h teamsHarness) hop(ctx context.Context, parent string) (string, error) {
	out, err := authorityv1.NewAuthorityServiceClient(h.conn).Issue(ctx, &authorityv1.IssueRequest{
		As:    &authorityv1.IssueRequest_ParentToken{ParentToken: parent},
		Actor: &authorityv1.WorkloadCredential{Credential: h.credential(teamsSolution)}, OperationBindingId: teamsBinding, Audience: teamsStore})
	return out.GetToken(), err
}

// checkHop checks, at the store, a capability the probe holds there.
func (h teamsHarness) checkHop(ctx context.Context, token string) (*authorityv1.CheckResponse, error) {
	return authorityv1.NewAuthorityServiceClient(h.conn).Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: teamsStore})
}

// holds is the actions a checked capability carries on the probe's kind.
func holds(out *authorityv1.CheckResponse) []string {
	var actions []string
	for _, sc := range out.GetContext().GetAuthorityScopes() {
		if sc.GetResourceKind() == teamsKind {
			actions = append(actions, sc.GetActions()...)
		}
	}
	return actions
}

func testHostTeams(t *testing.T, ctx context.Context, h teamsHarness) {
	refused := func(t *testing.T, err error, code codes.Code, reason string) {
		t.Helper()
		require.Equal(t, code, status.Code(err), "%v", err)
		require.Contains(t, status.Convert(err).Message(), reason)
	}
	// The probe: a solution whose user reads its items and whose admin also
	// writes them, installed at both organisations by their administrators.
	// Either role reads the rows of the store the probe reaches through its
	// one binding, which is what the probe's own workload acts through on a
	// member's capability.
	item := func(actions ...string) []*authorityv1.WorkScopeV1 {
		return []*authorityv1.WorkScopeV1{wireScope(teamsKind, actions...)}
	}
	row := wireScope(teamsRowKind, "read")
	deliverModule(t, ctx, h.conn, h.signer, conformanceModule{alias: teamsStore, ceilings: []*authorityv1.WorkScopeV1{row}})
	require.NoError(t, h.installModule(ctx, teamsStore))
	deliverSolution(t, ctx, h.conn, h.signer, conformanceSolution{alias: teamsSolution, generation: 1, ceilings: item("read", "write"),
		roles:    map[string][]*authorityv1.WorkScopeV1{"admin": append(item("read", "write"), row), "user": append(item("read"), row)},
		bindings: []solutionhost.AuthorityBinding{{ID: teamsBinding, Audience: teamsStore, Operations: map[string][]string{"invoke": {teamsRowKind + ":read"}}}}})
	acme, err := installConformanceSolution(ctx, h.svc, h.core, teamsSolution, "", conformanceAlex)
	require.NoError(t, err)
	zoe := authority.Person{ID: conformanceZoe, Organization: globexOrganization}
	approval, err := h.core.Review(ctx, zoe, globexOrganization, teamsSolution)
	require.NoError(t, err)
	approval.OperationID = business.NewIDString()
	globex, err := h.svc.InstallAuthoritySolution(ctx, zoe, globexOrganization, teamsSolution, "", conformanceZoe, &approval)
	require.NoError(t, err)

	raceTeam := teamNamed(t, ctx, h.svc, fixtureOrganization, "Race team")
	castTeam := teamNamed(t, ctx, h.svc, fixtureOrganization, "Cast team")
	ops := teamNamed(t, ctx, h.svc, globexOrganization, "Ops")
	grant := func(t *testing.T, org, installation, role, team string) {
		t.Helper()
		_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: org, InstallationID: installation, Role: role, TeamID: team})
		require.NoError(t, err)
	}
	grant(t, fixtureOrganization, acme.ID, domain.UserRole, raceTeam)
	grant(t, fixtureOrganization, acme.ID, domain.AdminRole, castTeam)
	grant(t, globexOrganization, globex.ID, domain.UserRole, ops)
	remove := func(team, person string) error {
		return h.svc.RemoveTeamMember(ctx, conformanceAlex, &gen.RemoveTeamMemberRequest{TeamId: team, UserId: person})
	}
	add := func(team, person string) error {
		return h.svc.AddTeamMember(ctx, conformanceAlex, &gen.AddTeamMemberRequest{TeamId: team, UserId: person, Role: gen.TeamRole_TEAM_ROLE_MEMBER})
	}
	personEpoch := func(t *testing.T, person string) uint64 {
		t.Helper()
		var epoch uint64
		require.NoError(t, h.store.AuthorityCore().Read(ctx, func(tx authority.Tx) (err error) { epoch, err = tx.PersonEpoch(person); return err }))
		return epoch
	}

	t.Run("teams: a removal from a team takes effect on the next check, for that member alone: what another member was issued before it still stands, and putting them back revives nothing issued before", func(t *testing.T) {
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		before, err := h.issue(racer)
		require.NoError(t, err)
		kept, err := h.issue(stayer)
		require.NoError(t, err)
		out, err := h.check(ctx, before)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "the member holds the team's user role and nothing more")

		require.NoError(t, remove(raceTeam, teamsRacer))
		_, err = h.check(ctx, before)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.issue(racer)
		refused(t, err, codes.PermissionDenied, "holds no role")
		// The member who stayed is untouched: the very capability they were
		// issued before the removal passes its check after it. A membership
		// row moves the revision of the person it names and no other
		// (migration 86), so nothing of theirs was ended, and nothing needs
		// issuing again.
		stayerEpoch := personEpoch(t, teamsStayer)
		out, err = h.check(ctx, kept)
		require.NoError(t, err, "what another member was issued before the removal still stands after it")
		require.Equal(t, []string{"read"}, holds(out))
		fresh, err := h.issue(stayer)
		require.NoError(t, err, "and they are issued what they hold, as before")
		out, err = h.check(ctx, fresh)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out))

		// Putting the member back revives nothing issued before the removal,
		// and ends nothing of the member who stayed either.
		require.NoError(t, add(raceTeam, teamsRacer))
		_, err = h.check(ctx, before)
		refused(t, err, codes.PermissionDenied, "revoked")
		again, err := h.issue(racer)
		require.NoError(t, err)
		out, err = h.check(ctx, again)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "back in the team, its role again, on a fresh issue")
		_, err = h.check(ctx, kept)
		require.NoError(t, err, "the same capability stands through the removal and the return")
		require.Equal(t, stayerEpoch, personEpoch(t, teamsStayer), "neither change moved the epoch of the member who stayed")
	})

	t.Run("teams: a team's role is exactly the team's role: a member holds it and no more, a person in no team holds nothing, and it follows what the team is granted", func(t *testing.T) {
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		outsider, _ := h.signIn(t, ctx, "fixture-no-roles")
		issuer := authorityv1.NewAuthorityServiceClient(h.conn)
		token, err := h.issue(stayer)
		require.NoError(t, err)
		out, err := h.check(ctx, token)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "the team holds the user role, so its member reads and nothing more")
		// Asked for by name, what the team's role does not hold is refused.
		_, err = issuer.Issue(stayer, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: teamsSolution, Scopes: item("write")})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "a member asks for what the team's role does not hold: %v", err)
		// A member of the organisation in no team, granted nothing, holds nothing.
		_, err = h.issue(outsider)
		refused(t, err, codes.PermissionDenied, "holds no role")

		// The team is granted the admin role as well: its members hold that,
		// from the next issue; and once it is revoked, exactly the user role again.
		grant(t, fixtureOrganization, acme.ID, domain.AdminRole, raceTeam)
		wider, err := h.issue(stayer)
		require.NoError(t, err)
		out, err = h.check(ctx, wider)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"read", "write"}, holds(out), "the team's two roles")
		_, err = h.issue(outsider)
		refused(t, err, codes.PermissionDenied, "holds no role")
		_, err = h.core.RevokeRole(ctx, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization},
			authority.RoleRequest{Organization: fixtureOrganization, InstallationID: acme.ID, Role: domain.AdminRole, TeamID: raceTeam})
		require.NoError(t, err)
		_, err = h.check(ctx, wider)
		refused(t, err, codes.PermissionDenied, "revoked")
		narrowed, err := h.issue(stayer)
		require.NoError(t, err)
		out, err = h.check(ctx, narrowed)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "the role the team still holds, and nothing of the one it lost")
	})

	t.Run("teams: a membership row and the person's epoch change in one transaction, whoever writes the row", func(t *testing.T) {
		// The epoch the core seals a capability to is moved by the database
		// when a team_members row is written (a trigger in the row's own
		// transaction), not by code that follows the write. So there is no
		// instant, and no crash, between the directory write and the epoch
		// bump: a write that commits moved the epoch, and one that did not
		// commit moved nothing.
		start := personEpoch(t, teamsRacer)
		failed := errors.New("the process died after the directory write")
		err := h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			if _, err := storetx.Tx(ctx).Exec(ctx, `DELETE FROM public.team_members WHERE team_id = $1 AND user_id = $2`, raceTeam, teamsRacer); err != nil {
				return err
			}
			return failed
		})
		require.ErrorIs(t, err, failed)
		require.Equal(t, start, personEpoch(t, teamsRacer), "a write that did not commit moved no epoch")
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		token, err := h.issue(racer)
		require.NoError(t, err, "and the member is still one")

		// A row removed by a path that knows nothing of the authority (plain
		// SQL, as a directory sync or an operator's repair would) still ends
		// what the membership gave, on the next check.
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			_, err := storetx.Tx(ctx).Exec(ctx, `DELETE FROM public.team_members WHERE team_id = $1 AND user_id = $2`, raceTeam, teamsRacer)
			return err
		}))
		require.Greater(t, personEpoch(t, teamsRacer), start, "the committed write moved the epoch")
		_, err = h.check(ctx, token)
		refused(t, err, codes.PermissionDenied, "revoked")
		require.NoError(t, add(raceTeam, teamsRacer))
	})

	t.Run("teams: a removal racing issuance never leaves a capability standing, a failed issuance is a refusal or a retry, and the member who stayed keeps theirs", func(t *testing.T) {
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		// Issued once, before any round: it is checked after every removal
		// and every return, and stands through all of them.
		kept, err := h.issue(stayer)
		require.NoError(t, err)
		for round := range 8 {
			var mu sync.Mutex
			var issued []string
			var wg sync.WaitGroup
			begin := make(chan struct{})
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-begin
					for range 4 {
						token, err := h.issue(racer)
						switch status.Code(err) {
						case codes.OK:
							mu.Lock()
							issued = append(issued, token)
							mu.Unlock()
						case codes.PermissionDenied:
							// The removal was read: the member holds no role, or
							// their permissions changed while it was issued.
						case codes.Aborted, codes.Unavailable:
							// The decision's transaction lost to the removal's
							// and is to be asked again.
						default:
							t.Errorf("round %d: an issuance racing the removal answered %v: a failed issuance answers PermissionDenied, Aborted or Unavailable", round, err)
						}
					}
				}()
			}
			var removal error
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-begin
				removal = remove(raceTeam, teamsRacer)
			}()
			close(begin)
			wg.Wait()
			require.NoError(t, removal)
			// The removal is committed: whatever was issued around it, before
			// or while it committed, is refused now.
			for _, token := range issued {
				_, err := h.check(ctx, token)
				refused(t, err, codes.PermissionDenied, "revoked")
			}
			_, err := h.issue(racer)
			refused(t, err, codes.PermissionDenied, "holds no role")
			_, err = h.check(ctx, kept)
			require.NoError(t, err, "round %d: the removal ended nothing of the member who stayed", round)
			require.NoError(t, add(raceTeam, teamsRacer))
			_, err = h.check(ctx, kept)
			require.NoError(t, err, "round %d: nor did the return", round)
		}
	})

	t.Run("teams: what a module holds on a member's chain ends with the membership, on the next check, and another member's stands", func(t *testing.T) {
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		root, err := h.issue(racer)
		require.NoError(t, err)
		child, err := h.hop(ctx, root)
		require.NoError(t, err, "the probe acts on its member's capability through its binding")
		out, err := h.checkHop(ctx, child)
		require.NoError(t, err)
		require.Equal(t, teamsRacer, out.GetContext().GetOwnerPrincipalId(), "the child is the member's, held by the module")
		require.Len(t, out.GetContext().GetActorChain(), 1)
		require.Equal(t, teamsSolution, out.GetContext().GetActorChain()[0].GetPrincipalId())
		otherRoot, err := h.issue(stayer)
		require.NoError(t, err)
		otherChild, err := h.hop(ctx, otherRoot)
		require.NoError(t, err)

		// The member leaves. The child is sealed to its owner, who is the
		// member, so it is refused where the module presents it, and the
		// module is issued no more on the capability it still holds.
		require.NoError(t, remove(raceTeam, teamsRacer))
		_, err = h.checkHop(ctx, child)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.hop(ctx, root)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "a hop on a capability the removal ended: %v", err)
		// The module's hop on the member who stayed is untouched, and it is
		// issued another on the same parent.
		_, err = h.checkHop(ctx, otherChild)
		require.NoError(t, err, "what the module holds on another member's chain still stands")
		_, err = h.hop(ctx, otherRoot)
		require.NoError(t, err)

		// Back in the team: nothing issued before is revived, at the probe or
		// through it.
		require.NoError(t, add(raceTeam, teamsRacer))
		_, err = h.checkHop(ctx, child)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.hop(ctx, root)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		_, err = h.checkHop(ctx, otherChild)
		require.NoError(t, err)
	})

	t.Run("teams: a cast is kept in the store, holds the team's role and nothing of the person's own, and ends with the membership", func(t *testing.T) {
		sessions := sessionv1.NewSessionServiceClient(h.conn)
		caster, own := h.signIn(t, ctx, "fixture-team-caster")
		// The caster holds the probe's user role directly and its admin role
		// through the cast team.
		_, err := h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: acme.ID, Role: domain.UserRole, PersonID: teamsCaster})
		require.NoError(t, err)
		castable, err := sessions.ListCastableTeams(caster, &sessionv1.ListCastableTeamsRequest{})
		require.NoError(t, err)
		var listed []string
		for _, team := range castable.GetTeams() {
			listed = append(listed, team.GetTeamId())
		}
		require.Contains(t, listed, castTeam)
		require.NotContains(t, listed, ops, "another organisation's team is never offered")

		cast, err := sessions.OpenTeamCast(caster, &sessionv1.OpenTeamCastRequest{TeamId: castTeam})
		require.NoError(t, err)
		require.Equal(t, castTeam, cast.GetCastTeamId())
		require.Equal(t, own.GetPersonId(), cast.GetPersonId(), "a cast stays the session of the person who opened it")
		var storedTeam, storedPerson, storedParent string
		require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT team_id, person_id, parent_session_id FROM public.authority_core_role_views WHERE session_id = $1`, cast.GetSessionId()).
				Scan(&storedTeam, &storedPerson, &storedParent)
		}))
		require.Equal(t, []string{castTeam, teamsCaster, own.GetSessionId()}, []string{storedTeam, storedPerson, storedParent}, "the cast is a row of this host's store")

		asCast := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+cast.GetBearer())
		token, err := h.issue(asCast)
		require.NoError(t, err)
		out, err := h.check(ctx, token)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"read", "write"}, holds(out), "the cast holds the team's admin role")

		// A role view of the person's own role narrows to it and never widens.
		view, err := sessions.OpenRoleView(caster, &sessionv1.OpenRoleViewRequest{InstallationId: acme.ID, Roles: []string{domain.UserRole}})
		require.NoError(t, err)
		asView := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+view.GetBearer())
		viewed, err := h.issue(asView)
		require.NoError(t, err)
		out, err = h.check(ctx, viewed)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "the view holds the one role it was opened with")
		_, err = sessions.OpenRoleView(asView, &sessionv1.OpenRoleViewRequest{InstallationId: acme.ID, Roles: []string{domain.AdminRole}})
		require.Error(t, err, "a view is never widened")
		_, err = sessions.OpenRoleView(asCast, &sessionv1.OpenRoleViewRequest{InstallationId: acme.ID, Roles: []string{domain.UserRole}})
		require.Error(t, err, "and a cast is never changed into a view")
		_, err = sessions.OpenTeamCast(asCast, &sessionv1.OpenTeamCastRequest{TeamId: raceTeam})
		require.Error(t, err, "nor recast")

		// A member of another team, who could grant nothing of this one, is refused.
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		_, err = sessions.OpenTeamCast(racer, &sessionv1.OpenTeamCastRequest{TeamId: castTeam})
		refused(t, err, codes.PermissionDenied, "could not grant")

		// An administrator acts as the team without belonging to it: they
		// could grant what it holds. That cast holds the team's role by the
		// team's grant, not by anybody's membership of it.
		alex, _ := h.signIn(t, ctx, "fixture-alex")
		adminCast, err := sessions.OpenTeamCast(alex, &sessionv1.OpenTeamCastRequest{TeamId: castTeam})
		require.NoError(t, err)
		asAdminCast := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+adminCast.GetBearer())
		adminToken, err := h.issue(asAdminCast)
		require.NoError(t, err)
		out, err = h.check(ctx, adminToken)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"read", "write"}, holds(out), "the administrator's cast holds the team's admin role")

		// The membership ends: the member's cast is issued nothing more, what
		// it was issued is refused, and the team is offered no more.
		require.NoError(t, remove(castTeam, teamsCaster))
		_, err = h.check(ctx, token)
		refused(t, err, codes.PermissionDenied, "revoked")
		// The administrator's cast derives nothing from the member who left:
		// the team holds what it held and they could still grant it, so what
		// that cast was issued stands, and it is issued again.
		out, err = h.check(ctx, adminToken)
		require.NoError(t, err, "a cast by somebody who is no member is not ended by a member leaving")
		require.ElementsMatch(t, []string{"read", "write"}, holds(out))
		_, err = h.issue(asAdminCast)
		require.NoError(t, err)
		_, err = h.issue(asCast)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
		castable, err = sessions.ListCastableTeams(caster, &sessionv1.ListCastableTeamsRequest{})
		require.NoError(t, err)
		for _, team := range castable.GetTeams() {
			require.NotEqual(t, castTeam, team.GetTeamId())
		}
		_, err = sessions.OpenTeamCast(caster, &sessionv1.OpenTeamCastRequest{TeamId: castTeam})
		refused(t, err, codes.PermissionDenied, "could not grant")
		// Their own role stands: what they hold directly is issued again.
		direct, err := h.issue(caster)
		require.NoError(t, err)
		out, err = h.check(ctx, direct)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out))
		require.NoError(t, add(castTeam, teamsCaster))
	})

	t.Run("teams: two organisations' teams share one store and nothing else", func(t *testing.T) {
		installations := installationv1.NewInstallationServiceClient(h.conn)
		sessions := sessionv1.NewSessionServiceClient(h.conn)
		alex, _ := h.signIn(t, ctx, "fixture-alex")
		zoeCtx, _ := h.signIn(t, ctx, "fixture-zoe")
		omar, _ := h.signIn(t, ctx, "fixture-omar")

		// A team of another organisation is granted nothing here, by either
		// administrator, and by the host's own path.
		_, err := installations.GrantRole(alex, &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID, Role: domain.UserRole, TeamId: ops})
		require.Error(t, err, "Acme's administrator grants Acme's installation to a Globex team")
		require.NotEqual(t, codes.Internal, status.Code(err), "%v", err)
		_, err = installations.GrantRole(zoeCtx, &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID, Role: domain.UserRole, TeamId: ops})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "Globex's administrator names Acme's installation: %v", err)
		_, err = h.core.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: fixtureOrganization, InstallationID: acme.ID, Role: domain.UserRole, TeamID: ops})
		require.Error(t, err, "the host's own path grants no role across organisations")

		// Nobody casts onto another organisation's team, an administrator included.
		_, err = sessions.OpenTeamCast(alex, &sessionv1.OpenTeamCastRequest{TeamId: ops})
		require.Error(t, err)
		require.NotEqual(t, codes.Internal, status.Code(err), "%v", err)
		_, err = sessions.OpenTeamCast(zoeCtx, &sessionv1.OpenTeamCastRequest{TeamId: raceTeam})
		require.Error(t, err)

		// Each organisation's members hold their own installation's role and
		// are refused at the other's, which is the same audience.
		held, err := h.issue(omar)
		require.NoError(t, err)
		out, err := h.check(ctx, held)
		require.NoError(t, err)
		require.Equal(t, globexOrganization, out.GetContext().GetTenantId())
		require.Equal(t, []string{"read"}, holds(out))

		// A membership change in one organisation ends nothing in the other.
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		acmeToken, err := h.issue(racer)
		require.NoError(t, err)
		require.NoError(t, h.svc.RemoveTeamMember(ctx, conformanceZoe, &gen.RemoveTeamMemberRequest{TeamId: ops, UserId: "00000000-0000-7000-8000-0000000000b6"}))
		_, err = h.check(ctx, held)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.check(ctx, acmeToken)
		require.NoError(t, err, "Acme's member is untouched by Globex's removal")
		require.NoError(t, h.svc.AddTeamMember(ctx, conformanceZoe, &gen.AddTeamMemberRequest{TeamId: ops, UserId: "00000000-0000-7000-8000-0000000000b6", Role: gen.TeamRole_TEAM_ROLE_MEMBER}))
		_, err = h.check(ctx, acmeToken)
		require.NoError(t, err, "nor by Globex's member returning")

		// And the other way: Acme's removal and return end what Acme's member
		// held, and nothing of Globex's.
		held, err = h.issue(omar)
		require.NoError(t, err)
		require.NoError(t, remove(raceTeam, teamsRacer))
		_, err = h.check(ctx, acmeToken)
		refused(t, err, codes.PermissionDenied, "revoked")
		out, err = h.check(ctx, held)
		require.NoError(t, err, "Globex's member is untouched by Acme's removal")
		require.Equal(t, globexOrganization, out.GetContext().GetTenantId())
		require.NoError(t, add(raceTeam, teamsRacer))
		_, err = h.check(ctx, held)
		require.NoError(t, err, "nor by Acme's member returning")
	})

	t.Run("teams: the session interface's fixture membership calls are not served: the administrator is told so, anybody else is refused, and no membership moves", func(t *testing.T) {
		sessions := sessionv1.NewSessionServiceClient(h.conn)
		alex, _ := h.signIn(t, ctx, "fixture-alex")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		cast, err := sessions.OpenTeamCast(alex, &sessionv1.OpenTeamCastRequest{TeamId: castTeam})
		require.NoError(t, err)
		asCast := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+cast.GetBearer())
		held, err := h.issue(stayer)
		require.NoError(t, err)
		epoch := personEpoch(t, teamsStayer)
		calls := map[string]func(context.Context) error{
			"AddFixtureTeamMember": func(ctx context.Context) error {
				_, err := sessions.AddFixtureTeamMember(ctx, &sessionv1.AddFixtureTeamMemberRequest{TeamId: castTeam, PersonId: teamsStayer})
				return err
			},
			"RemoveFixtureTeamMember": func(ctx context.Context) error {
				_, err := sessions.RemoveFixtureTeamMember(ctx, &sessionv1.RemoveFixtureTeamMemberRequest{TeamId: raceTeam, PersonId: teamsStayer})
				return err
			},
		}
		for name, call := range calls {
			require.Equal(t, codes.Unimplemented, status.Code(call(alex)), "%s as the organisation's administrator: %v", name, call(alex))
			require.Equal(t, codes.PermissionDenied, status.Code(call(stayer)), "%s as a member: %v", name, call(stayer))
			require.Equal(t, codes.PermissionDenied, status.Code(call(asCast)), "%s as the administrator's cast: %v", name, call(asCast))
			require.Equal(t, codes.Unauthenticated, status.Code(call(ctx)), "%s with no session: %v", name, call(ctx))
		}
		require.Equal(t, epoch, personEpoch(t, teamsStayer), "no call moved the person's epoch")
		out, err := h.check(ctx, held)
		require.NoError(t, err, "what the member held stands: they are in the team they were in")
		require.Equal(t, []string{"read"}, holds(out), "and in no other")
	})

	t.Run("teams: a membership change moves the changed person's epoch and never an organisation's revision: another member's and another organisation's earlier capabilities still check and are hopped on; put back, nothing issued before is revived anywhere, a fresh issue works, and leaving again ends it", func(t *testing.T) {
		revision := func(t *testing.T, organization string) uint64 {
			t.Helper()
			var revision uint64
			require.NoError(t, h.store.AuthorityCore().Read(ctx, func(tx authority.Tx) (err error) {
				revision, err = tx.AuthorizationRevision(organization)
				return err
			}))
			return revision
		}
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		omar, _ := h.signIn(t, ctx, "fixture-omar")
		kept, err := h.issue(stayer)
		require.NoError(t, err)
		keptChild, err := h.hop(ctx, kept)
		require.NoError(t, err)
		elsewhere, err := h.issue(omar)
		require.NoError(t, err)
		elsewhereChild, err := h.hop(ctx, elsewhere)
		require.NoError(t, err, "the probe acts on the other organisation's member's capability too")
		first, err := h.issue(racer)
		require.NoError(t, err)
		firstChild, err := h.hop(ctx, first)
		require.NoError(t, err)

		acmeRevision, globexRevision := revision(t, fixtureOrganization), revision(t, globexOrganization)
		stayerEpoch, omarEpoch := personEpoch(t, teamsStayer), personEpoch(t, "00000000-0000-7000-8000-0000000000b6")
		stands := func(t *testing.T, change string) {
			t.Helper()
			require.Equal(t, acmeRevision, revision(t, fixtureOrganization), "%s moved the organisation's revision", change)
			require.Equal(t, globexRevision, revision(t, globexOrganization), "%s moved another organisation's revision", change)
			require.Equal(t, stayerEpoch, personEpoch(t, teamsStayer), "%s moved another member's epoch", change)
			require.Equal(t, omarEpoch, personEpoch(t, "00000000-0000-7000-8000-0000000000b6"), "%s moved the epoch of a person of another organisation", change)
			for name, token := range map[string]string{"another member": kept, "a member of another organisation": elsewhere} {
				_, err := h.check(ctx, token)
				require.NoError(t, err, "%s ended what %s was issued before it", change, name)
				_, err = h.hop(ctx, token)
				require.NoError(t, err, "%s refused the hop on what %s was issued before it", change, name)
			}
			for name, token := range map[string]string{"another member": keptChild, "a member of another organisation": elsewhereChild} {
				_, err := h.checkHop(ctx, token)
				require.NoError(t, err, "%s ended, at the store, what the probe held for %s", change, name)
			}
		}
		// dead holds one capability and the probe's hop on it to being refused
		// everywhere: at the probe's check, at the store's, and at a new hop.
		dead := func(t *testing.T, root, child string) {
			t.Helper()
			_, err := h.check(ctx, root)
			refused(t, err, codes.PermissionDenied, "revoked")
			_, err = h.checkHop(ctx, child)
			refused(t, err, codes.PermissionDenied, "revoked")
			_, err = h.hop(ctx, root)
			require.Equal(t, codes.PermissionDenied, status.Code(err), "a hop on a capability the change ended: %v", err)
		}
		stands(t, "nothing")

		epoch := personEpoch(t, teamsRacer)
		require.NoError(t, remove(raceTeam, teamsRacer))
		require.Greater(t, personEpoch(t, teamsRacer), epoch, "the removal moved the epoch of the person removed")
		dead(t, first, firstChild)
		stands(t, "a removal")
		_, err = h.issue(racer)
		refused(t, err, codes.PermissionDenied, "holds no role")

		epoch = personEpoch(t, teamsRacer)
		require.NoError(t, add(raceTeam, teamsRacer))
		require.Greater(t, personEpoch(t, teamsRacer), epoch, "the return moved the epoch of the person put back")
		// Asked once and asked again: nothing from before is revived.
		dead(t, first, firstChild)
		stands(t, "a return")
		again, err := h.issue(racer)
		require.NoError(t, err, "put back, the member is issued afresh")
		out, err := h.check(ctx, again)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out))
		againChild, err := h.hop(ctx, again)
		require.NoError(t, err)
		_, err = h.checkHop(ctx, againChild)
		require.NoError(t, err)
		dead(t, first, firstChild)

		// Leaving again ends what the second membership was issued, and
		// revives nothing of the first.
		require.NoError(t, remove(raceTeam, teamsRacer))
		dead(t, again, againChild)
		dead(t, first, firstChild)
		stands(t, "a second removal")
		_, err = h.issue(racer)
		refused(t, err, codes.PermissionDenied, "holds no role")
		require.NoError(t, add(raceTeam, teamsRacer))
		stands(t, "a second return")
	})

	t.Run("teams: a removal held open between its write and its commit while issuers run leaves no capability standing, at the probe, at its store or at a hop", func(t *testing.T) {
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		kept, err := h.issue(stayer)
		require.NoError(t, err)
		member := func(t *testing.T) int {
			t.Helper()
			var count int
			require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
				return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.team_members WHERE team_id = $1 AND user_id = $2`, raceTeam, teamsRacer).Scan(&count)
			}))
			return count
		}
		for round := range 6 {
			widened := round%2 == 0
			// Where the seam holds the change: read from another connection
			// while it is held, the row is still there (the delete is written
			// and not committed), and once the removal returned it is gone.
			var seen atomic.Int64
			seen.Store(-1)
			if widened {
				inner := h.widen
				h := h
				h.widen = func(pause func()) func() {
					return inner(func() {
						var count int
						if err := h.store.WithControlPlane(context.WithoutCancel(ctx), func(ctx context.Context) error {
							return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.team_members WHERE team_id = $1 AND user_id = $2`, raceTeam, teamsRacer).Scan(&count)
						}); err == nil {
							seen.Store(int64(count))
						}
						pause()
					})
				}
				race := h.raceMembershipChange(t, ctx, racer, func() error { return remove(raceTeam, teamsRacer) }, true)
				require.Equal(t, 1, race.paused, "round %d: the removal was held once, at the seam", round)
				require.Positive(t, race.held, "round %d: the issuers asked while the removal was held open", round)
				t.Logf("round %d: held open, the removal raced %d asks; %d capabilities and %d hops were issued around it", round, race.held, len(race.roots), len(race.children))
				require.EqualValues(t, 1, seen.Load(), "round %d: held at the seam, the removal is written and not committed: another connection still reads the row", round)
				requireNothingStands(t, ctx, h, round, "held between its write and its commit", race)
			} else {
				race := h.raceMembershipChange(t, ctx, racer, func() error { return remove(raceTeam, teamsRacer) }, false)
				require.Zero(t, race.paused)
				requireNothingStands(t, ctx, h, round, "run as the host runs it", race)
			}
			require.Zero(t, member(t), "round %d: the removal is committed", round)
			_, err := h.issue(racer)
			refused(t, err, codes.PermissionDenied, "holds no role")
			_, err = h.check(ctx, kept)
			require.NoError(t, err, "round %d: the removal ended nothing of the member who stayed", round)
			require.NoError(t, add(raceTeam, teamsRacer))
		}
	})

	t.Run("teams: a member holds the team's role and no more: an ask beyond it is refused as widening, never trimmed, the member administers no role, and a person outside the team holds nothing through it", func(t *testing.T) {
		installations := installationv1.NewInstallationServiceClient(h.conn)
		issuer := authorityv1.NewAuthorityServiceClient(h.conn)
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		outsider, _ := h.signIn(t, ctx, "fixture-no-roles")
		alex, _ := h.signIn(t, ctx, "fixture-alex")
		held, err := h.issue(stayer)
		require.NoError(t, err)
		out, err := h.check(ctx, held)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out))
		// An ask beyond the team's role is refused, never answered with the
		// part of it the role holds: at the probe and at the probe's hop.
		_, err = issuer.Issue(stayer, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: teamsSolution, Scopes: item("read", "write")})
		refused(t, err, codes.PermissionDenied, "beyond what the owner holds")
		_, err = issuer.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: held},
			Actor: &authorityv1.WorkloadCredential{Credential: h.credential(teamsSolution)}, OperationBindingId: teamsBinding, Audience: teamsStore,
			Scopes: []*authorityv1.WorkScopeV1{wireScope(teamsRowKind, "read", "write")}})
		refused(t, err, codes.PermissionDenied, "widens")

		// The member administers nothing: they grant, revoke and list no role,
		// for themself or for their team.
		grantsOf := func(t *testing.T) string {
			t.Helper()
			listed, err := installations.ListRoleGrants(alex, &installationv1.ListRoleGrantsRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID})
			require.NoError(t, err)
			return listed.String()
		}
		grants := grantsOf(t)
		for subject, named := range map[string][2]string{"themself": {teamsStayer, ""}, "their team": {"", raceTeam}} {
			_, err := installations.GrantRole(stayer, &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID, Role: domain.AdminRole, PersonId: named[0], TeamId: named[1]})
			require.Equal(t, codes.PermissionDenied, status.Code(err), "GrantRole of admin to %s by a member who holds user through a team: %v", subject, err)
			_, err = installations.RevokeRole(stayer, &installationv1.RevokeRoleRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID, Role: domain.UserRole, PersonId: named[0], TeamId: named[1]})
			require.Equal(t, codes.PermissionDenied, status.Code(err), "RevokeRole from %s by a member who holds user through a team: %v", subject, err)
		}
		_, err = installations.ListRoleGrants(stayer, &installationv1.ListRoleGrantsRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID})
		require.Equal(t, codes.PermissionDenied, status.Code(err), "ListRoleGrants by a member who holds user through a team: %v", err)
		require.Equal(t, grants, grantsOf(t), "refused, and nothing changed")
		_, err = h.check(ctx, held)
		require.NoError(t, err, "what the member held stands through their refused asks")

		// A person of the organisation outside the team holds nothing through
		// it and is not offered it to act as.
		_, err = h.issue(outsider)
		refused(t, err, codes.PermissionDenied, "holds no role")
		castable, err := sessionv1.NewSessionServiceClient(h.conn).ListCastableTeams(outsider, &sessionv1.ListCastableTeamsRequest{})
		require.NoError(t, err)
		for _, team := range castable.GetTeams() {
			require.NotEqual(t, raceTeam, team.GetTeamId())
		}
	})

	t.Run("teams: a team is its organisation's: another organisation's administrator is refused it by name, on their own installation and on this one's", func(t *testing.T) {
		installations := installationv1.NewInstallationServiceClient(h.conn)
		alex, _ := h.signIn(t, ctx, "fixture-alex")
		zoeCtx, _ := h.signIn(t, ctx, "fixture-zoe")
		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		held, err := h.issue(racer)
		require.NoError(t, err)
		_, err = installations.GrantRole(zoeCtx, &installationv1.GrantRoleRequest{OrganizationId: globexOrganization, InstallationId: globex.ID, Role: domain.UserRole, TeamId: raceTeam})
		refused(t, err, codes.PermissionDenied, "not a team of")
		_, err = installations.GrantRole(alex, &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: acme.ID, Role: domain.UserRole, TeamId: ops})
		refused(t, err, codes.PermissionDenied, "not a team of")
		listed, err := installations.ListRoleGrants(zoeCtx, &installationv1.ListRoleGrantsRequest{OrganizationId: globexOrganization, InstallationId: globex.ID})
		require.NoError(t, err)
		require.NotContains(t, listed.String(), raceTeam, "the other organisation's installation lists no grant to this organisation's team")
		_, err = h.check(ctx, held)
		require.NoError(t, err, "a refused grant ends nothing")
	})

	t.Run("teams: deleting a team ends what each former member was issued through it", func(t *testing.T) {
		created, err := h.svc.CreateTeam(ctx, conformanceAlex, &gen.CreateTeamRequest{OrgId: fixtureOrganization, Name: "Disbanded team"})
		require.NoError(t, err)
		disbanded := created.GetTeam().GetId()
		grant(t, fixtureOrganization, acme.ID, domain.AdminRole, disbanded)
		require.NoError(t, add(disbanded, teamsStayer))
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		token, err := h.issue(stayer)
		require.NoError(t, err)
		out, err := h.check(ctx, token)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"read", "write"}, holds(out), "the race team's user role and this team's admin role")
		epoch := personEpoch(t, teamsStayer)

		require.NoError(t, h.svc.DeleteTeam(ctx, conformanceAlex, &gen.DeleteTeamRequest{TeamId: disbanded}))
		require.Greater(t, personEpoch(t, teamsStayer), epoch, "the team's deletion removed the member's row, which moved their epoch")
		_, err = h.check(ctx, token)
		refused(t, err, codes.PermissionDenied, "revoked")
		token, err = h.issue(stayer)
		require.NoError(t, err)
		out, err = h.check(ctx, token)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "what the member holds without the team")
	})
	t.Run("teams: identity-provider groups feed a team: a person joins and leaves it with their verified groups, on the next check", func(t *testing.T) {
		const group = "probe-admins"
		groupTeam := teamNamed(t, ctx, h.svc, fixtureOrganization, "Group team")
		grant(t, fixtureOrganization, acme.ID, domain.AdminRole, groupTeam)
		members := func(t *testing.T, team string) []string {
			t.Helper()
			var out []string
			require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
				rows, err := storetx.Tx(ctx).Query(ctx, `SELECT user_id::text FROM public.team_members WHERE team_id = $1 ORDER BY 1`, team)
				if err != nil {
					return err
				}
				defer rows.Close()
				out = nil
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						return err
					}
					out = append(out, id)
				}
				return rows.Err()
			}))
			return out
		}
		applied := func(t *testing.T, person string) int {
			t.Helper()
			var count int
			require.NoError(t, h.store.WithControlPlane(ctx, func(ctx context.Context) error {
				return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE event_type = $1 AND resource_id = $2`,
					string(business.EventTeamIdentityProviderGroupsApplied), person).Scan(&count)
			}))
			return count
		}
		// A group feeds teams of its own organisation alone.
		require.ErrorIs(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, ops), business.ErrIdentityProviderGroupTeamNotInOrganization)
		require.ErrorIs(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, " padded ", groupTeam), business.ErrIdentityProviderGroupInvalid)
		require.NoError(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, groupTeam))
		require.NoError(t, h.svc.MapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, groupTeam), "mapping twice changes nothing")
		mapped, err := h.svc.IdentityProviderGroupTeams(ctx, fixtureOrganization)
		require.NoError(t, err)
		require.Equal(t, []business.IdentityProviderGroupTeam{{Group: group, TeamID: groupTeam}}, mapped)
		none, err := h.svc.IdentityProviderGroupTeams(ctx, globexOrganization)
		require.NoError(t, err)
		require.Empty(t, none, "another organisation reads none of these mappings")

		racer, _ := h.signIn(t, ctx, "fixture-team-racer")
		asUser, err := h.issue(racer)
		require.NoError(t, err)
		out, err := h.check(ctx, asUser)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "before any group: the hand-edited team's user role alone")
		// Another member of the organisation, whose groups nobody applies:
		// what they hold now is checked after each application below.
		stayer, _ := h.signIn(t, ctx, "fixture-team-stayer")
		bystander, err := h.issue(stayer)
		require.NoError(t, err)

		// Added: the verified group puts the person in the team it feeds.
		before := applied(t, teamsRacer)
		change, err := h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, []string{group, "a-group-nothing-follows"})
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Added: []string{groupTeam}}, change)
		require.Equal(t, []string{teamsRacer}, members(t, groupTeam))
		require.Equal(t, before+1, applied(t, teamsRacer), "the change is one row of the audit journal")
		_, err = h.check(ctx, asUser)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.check(ctx, bystander)
		require.NoError(t, err, "one person's groups applied end nothing of another's")
		asAdmin, err := h.issue(racer)
		require.NoError(t, err)
		out, err = h.check(ctx, asAdmin)
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"read", "write"}, holds(out), "the group-fed team's admin role, on the next issue")

		// The same groups again change nothing and record nothing.
		change, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, []string{group})
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{}, change)
		require.Equal(t, before+1, applied(t, teamsRacer))
		_, err = h.check(ctx, asAdmin)
		require.NoError(t, err, "an application that changes nothing ends nothing: no row is written, so no revision moves")

		// A crash after the directory write and before the commit leaves
		// neither the membership nor the epoch moved, and no audit row.
		epoch := personEpoch(t, teamsRacer)
		died := errors.New("the process died before the commit")
		_, err = h.svc.ApplyIdentityProviderGroups(business.WithIdentityProviderGroupFault(ctx, died), fixtureOrganization, teamsRacer, nil)
		require.ErrorIs(t, err, died)
		require.Equal(t, []string{teamsRacer}, members(t, groupTeam), "the removal did not commit")
		require.Equal(t, epoch, personEpoch(t, teamsRacer), "and moved no epoch")
		require.Equal(t, before+1, applied(t, teamsRacer), "and recorded nothing")
		_, err = h.check(ctx, asAdmin)
		require.NoError(t, err, "so what the membership gave still stands")

		// Removed: the group is gone from what the provider verified. The
		// hand-edited team no group feeds is untouched.
		change, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, nil)
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Removed: []string{groupTeam}}, change)
		require.Empty(t, members(t, groupTeam))
		require.Contains(t, members(t, raceTeam), teamsRacer, "a team no group feeds keeps its members")
		require.Greater(t, personEpoch(t, teamsRacer), epoch)
		_, err = h.check(ctx, asAdmin)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.check(ctx, bystander)
		require.NoError(t, err, "nor does their removal from the group-fed team")
		asUser, err = h.issue(racer)
		require.NoError(t, err)
		out, err = h.check(ctx, asUser)
		require.NoError(t, err)
		require.Equal(t, []string{"read"}, holds(out), "what the person holds otherwise is issued again")

		// A person of another organisation is fed nothing by this
		// organisation's group, whatever their provider asserts.
		change, err = h.svc.ApplyIdentityProviderGroups(ctx, globexOrganization, "00000000-0000-7000-8000-0000000000b6", []string{group})
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{}, change)
		_, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, "00000000-0000-7000-8000-0000000000b6", []string{group})
		require.NoError(t, err)
		require.Empty(t, members(t, groupTeam), "a person who is no member of the organisation joins none of its teams")

		// Concurrent applications for one person never interleave: each is
		// all of its change or none, and the state left is one of the two
		// asked, agreeing with what the person is then issued.
		for round := range 6 {
			var wg sync.WaitGroup
			begin := make(chan struct{})
			errs := make([]error, 4)
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-begin
					groups := []string{group}
					if i%2 == 1 {
						groups = nil
					}
					_, errs[i] = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, groups)
				}()
			}
			close(begin)
			wg.Wait()
			for i, err := range errs {
				require.NoError(t, err, "round %d, application %d", round, i)
			}
			in := members(t, groupTeam)
			token, err := h.issue(racer)
			require.NoError(t, err)
			out, err := h.check(ctx, token)
			require.NoError(t, err)
			if len(in) == 1 {
				require.Equal(t, []string{teamsRacer}, in)
				require.ElementsMatch(t, []string{"read", "write"}, holds(out), "round %d: in the team, so its admin role", round)
			} else {
				require.Empty(t, in)
				require.Equal(t, []string{"read"}, holds(out), "round %d: out of the team, so the user role alone", round)
			}
		}
		_, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, nil)
		require.NoError(t, err)
		_, err = h.check(ctx, bystander)
		require.NoError(t, err, "every application above, concurrent ones included, ended nothing of another person's")

		// Put back by the group, then taken out by it while issuers run, the
		// application held open at the seam: the change is one person's again.
		// What they were issued before each change is refused at the probe, at
		// its store and at a hop; what another person held before either stands
		// and is hopped on; and no capability left standing carries the
		// group-fed team's role once the removal has returned.
		bystanderChild, err := h.hop(ctx, bystander)
		require.NoError(t, err)
		change, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, []string{group})
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{Added: []string{groupTeam}}, change)
		_, err = h.check(ctx, asUser)
		refused(t, err, codes.PermissionDenied, "revoked")
		_, err = h.hop(ctx, asUser)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "a hop on a capability from before the group put them back: %v", err)
		untouched := func(t *testing.T, change string) {
			t.Helper()
			_, err := h.check(ctx, bystander)
			require.NoError(t, err, "%s ended what another person held", change)
			_, err = h.hop(ctx, bystander)
			require.NoError(t, err, "%s refused the hop on what another person held", change)
			_, err = h.checkHop(ctx, bystanderChild)
			require.NoError(t, err, "%s ended, at the store, what the probe held for another person", change)
		}
		untouched(t, "one person put back by their group")
		race := h.raceMembershipChange(t, ctx, racer, func() error {
			_, err := h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, nil)
			return err
		}, true)
		require.GreaterOrEqual(t, race.paused, 1, "the group feed's application was held at the seam")
		require.Positive(t, race.held, "the issuers asked while the group's removal was held open")
		require.Empty(t, members(t, groupTeam))
		standing := 0
		for _, token := range race.roots {
			out, err := h.check(ctx, token)
			if err != nil {
				refused(t, err, codes.PermissionDenied, "revoked")
				_, err = h.hop(ctx, token)
				require.Equal(t, codes.PermissionDenied, status.Code(err), "a hop on a capability the group's removal ended: %v", err)
				continue
			}
			standing++
			require.Equal(t, []string{"read"}, holds(out), "a capability standing after the group's removal returned carries the group-fed team's role")
		}
		t.Logf("held open, the group's removal raced %d asks and %d issuances; %d stand, each issued after it and holding the hand-edited team's role alone", race.held, len(race.roots), standing)
		untouched(t, "one person removed by their group, the removal held open")

		// Unmapped, the team stops following the group: applying it feeds nothing.
		require.NoError(t, h.svc.UnmapIdentityProviderGroup(ctx, conformanceAlex, fixtureOrganization, group, groupTeam))
		change, err = h.svc.ApplyIdentityProviderGroups(ctx, fixtureOrganization, teamsRacer, []string{group})
		require.NoError(t, err)
		require.Equal(t, business.IdentityProviderGroupChange{}, change)
	})
}

// requireNothingStands holds a raced removal to having left nothing: every
// capability the member was issued around it is refused at the probe, every
// hop the probe made on one is refused at the store, and no new hop is given
// on any of them.
func requireNothingStands(t *testing.T, ctx context.Context, h teamsHarness, round int, how string, race membershipRace) {
	t.Helper()
	for _, token := range race.roots {
		_, err := h.check(ctx, token)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "round %d, a removal %s: of %d capabilities issued while the member was being removed, one still checks after the removal returned: %v", round, how, len(race.roots), err)
		require.Contains(t, status.Convert(err).Message(), "revoked")
		_, err = h.hop(ctx, token)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "round %d, a removal %s: one of %d capabilities is still hopped on after the removal returned: %v", round, how, len(race.roots), err)
	}
	for _, token := range race.children {
		_, err := h.checkHop(ctx, token)
		require.Equal(t, codes.PermissionDenied, status.Code(err), "round %d, a removal %s: of %d hops made while the member was being removed, one still checks at the store after the removal returned: %v", round, how, len(race.children), err)
	}
}
