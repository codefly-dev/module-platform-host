//go:build !pure

package adapters

// Two processes of accounts over one store, asked over the wire.
//
// The shared suite's case "a second process over the host's durable state is
// refused while the first serves" asks of a host one process serves that it
// refuse a second. Accounts is served by replicas, so a second process
// starts, and what the case is after has to hold another way: neither process
// goes on deciding from its memory what was ended through the other. This
// holds it with two operating-system processes: the test's own (the first)
// and a second replica started beside it
// (host_interface_replica_process_test.go), each with its own servers,
// module registry, audience vocabulary and view of the key ring, sharing
// Postgres and nothing else. Every question is asked through a process's
// listener; every change is made through one process and read at the other
// on its next call, with no wait, except the one this host states: which key
// a process signs with, followed on a timer.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	cache "github.com/codefly-dev/interface-cache/go/cache"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	installationv1 "accounts/pkg/gen/host/installation/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/membership"
)

// twoProcessState is what the restart test hands over: the desk's and the
// front's installations at Acme, a capability Remi holds at the desk, and
// Acme's revision.
// restartLedger is a module page delivered while two processes serve.
const restartLedger = "restart-ledger"

type twoProcessState struct {
	desk, front string
	held        string
	revision    int64
}

// everyoneIsAMember is an organization membership read that answers "member"
// for everybody, for ever: the worst a replica's cached membership can be,
// one that never hears of a removal.
type everyoneIsAMember struct{ asked atomic.Int64 }

func (m *everyoneIsAMember) GetOrgMembership(_ context.Context, orgID, userID string) (*gen.OrgMembership, error) {
	m.asked.Add(1)
	return &gen.OrgMembership{OrgId: orgID, UserId: userID, Role: gen.OrgRole_ORG_ROLE_MEMBER}, nil
}

// issued asks the probe's process, on a session already open, for what its
// person holds at audience, and answers the capability and the key that
// signed it.
func (r restartProbe) issued(session context.Context, audience string) (capability, key string, err error) {
	r.t.Helper()
	out, err := r.authority().Issue(session, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: audience})
	return out.GetToken(), out.GetContext().GetKeyId(), err
}

// published is the ids of the Work Context keys the probe's process publishes.
func (r restartProbe) published() []string {
	r.t.Helper()
	out, err := r.authority().Keys(r.h.ctx, &authorityv1.KeysRequest{})
	require.NoError(r.t, err)
	var ids []string
	for _, key := range out.GetKeys() {
		ids = append(ids, key.GetKeyId())
	}
	return ids
}

// workload asks the probe's process which installation a workload's
// credential is, and answers the code.
func (r restartProbe) workload(module, service string) codes.Code {
	_, err := installationv1.NewInstallationServiceClient(r.wire()).Current(r.h.ctx, &installationv1.CurrentInstallationRequest{ActorCredential: r.h.credential(module, service)})
	return status.Code(err)
}

func testTwoProcessesOverOneStore(t *testing.T, ctx context.Context, h *restartableHost, a restartProbe, hooks *conformance.RestartCase, was twoProcessState) {
	t.Run("two processes over one store", func(t *testing.T) {
		first := h.process()
		// The cluster's pods, scheduled before the second process starts: it
		// is handed the cluster as it stands.
		for _, module := range []string{restartSeededTarget, restartFront, restartCounter} {
			h.credential(module, module)
		}
		// The shared case's hook, as the production profile calls it: a
		// second process starts and serves, so it answers no refusal.
		require.NoError(t, hooks.SecondProcess(t), "a second process over the store is refused: accounts could not run a second replica, or be rolled out")
		replica := h.startReplica(t)
		b := restartProbe{t: t, h: h, conn: replica.conn}
		require.NotEqual(t, first.conn.Target(), replica.conn.Target(), "the second process serves on a listener of its own")

		admin := func(p restartProbe) context.Context { return p.signIn("dev-alice") }
		installations := func(p restartProbe) installationv1.InstallationServiceClient {
			return installationv1.NewInstallationServiceClient(p.wire())
		}
		role := func(t *testing.T, through restartProbe, grant bool, installation, person string) {
			t.Helper()
			var err error
			if grant {
				_, err = installations(through).GrantRole(admin(through), &installationv1.GrantRoleRequest{OrganizationId: fixtureOrganization, InstallationId: installation, Role: domain.UserRole, PersonId: person})
			} else {
				_, err = installations(through).RevokeRole(admin(through), &installationv1.RevokeRoleRequest{OrganizationId: fixtureOrganization, InstallationId: installation, Role: domain.UserRole, PersonId: person})
			}
			require.NoError(t, err)
		}
		// agree holds the two processes to one account of Acme's
		// installations, and each installation's revision to never going
		// backwards from one reading to the next.
		seen := map[string]uint64{}
		agree := func(t *testing.T) {
			t.Helper()
			atA, atB := a.installations(), b.installations()
			require.Len(t, atB, len(atA), "the two processes list different installations")
			for target, inst := range atA {
				other := atB[target]
				require.Equal(t, inst.GetId(), other.GetId(), "%s", target)
				require.Equal(t, inst.GetStatus(), other.GetStatus(), "%s: the two processes disagree on its status", target)
				require.Equal(t, inst.GetRevision(), other.GetRevision(), "%s: the two processes disagree on its revision", target)
				require.GreaterOrEqual(t, inst.GetRevision(), seen[target], "%s: its revision went backwards", target)
				seen[target] = inst.GetRevision()
			}
		}
		// revisions holds the two processes to one authorization revision
		// for the owner of a capability both admit, never behind the last.
		var owner uint64
		revisions := func(t *testing.T, token, audience string) {
			t.Helper()
			atA, err := a.authority().Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: audience})
			require.NoError(t, err)
			atB, err := b.authority().Check(ctx, &authorityv1.CheckRequest{Token: token, Audience: audience})
			require.NoError(t, err)
			require.Equal(t, atA.GetAuthorizationRevision(), atB.GetAuthorizationRevision(), "the two processes report different authorization revisions for one capability")
			require.GreaterOrEqual(t, atA.GetAuthorizationRevision(), owner, "the authorization revision went backwards")
			owner = atA.GetAuthorizationRevision()
		}

		t.Run("each admits what the other issued, and they report the same revisions", func(t *testing.T) {
			require.NoError(t, b.check(was.held, restartSeededTarget), "the second process refuses what the first issued")
			atSecond, err := b.issue(restartSeededToken, restartSeededTarget)
			require.NoError(t, err, "the second process issues on a role granted before it started")
			require.NoError(t, a.check(atSecond, restartSeededTarget), "the first process refuses what the second issued")
			require.Equal(t, was.revision, first.organizationRevision(t, ctx), "the second process's start moved the organisation's revision")
			revisions(t, was.held, restartSeededTarget)
			agree(t)
		})

		t.Run("a role revoked through the first is refused by the second on its next check, and one granted and revoked through the second by the first", func(t *testing.T) {
			role(t, a, false, was.desk, restartRemi)
			requireRefused(t, b.check(was.held, restartSeededTarget), codes.PermissionDenied, "the second process, of a capability whose role the first revoked")
			_, err := b.issue(restartSeededToken, restartSeededTarget)
			requireRefused(t, err, codes.PermissionDenied, "the second process, asked to issue on a role the first revoked")

			role(t, b, true, was.desk, restartBob)
			granted, err := a.issue("dev-bob", restartSeededTarget)
			require.NoError(t, err, "the first process issues on a role the second granted")
			require.NoError(t, b.check(granted, restartSeededTarget))
			role(t, b, false, was.desk, restartBob)
			requireRefused(t, a.check(granted, restartSeededTarget), codes.PermissionDenied, "the first process, of a capability whose role the second revoked")
			_, err = a.issue("dev-bob", restartSeededTarget)
			requireRefused(t, err, codes.PermissionDenied, "the first process, asked to issue on a role the second revoked")
			agree(t)
		})

		// Bob holds the desk's user role from here on.
		role(t, a, true, was.desk, restartBob)
		bob, err := b.issue("dev-bob", restartSeededTarget)
		require.NoError(t, err)

		t.Run("a suspension placed through one process stops the other on its next check, and lifting it there frees it", func(t *testing.T) {
			subject := &authorityv1.SuspensionSubject{Kind: authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_PERSON, Id: restartBob}
			for _, through := range []struct {
				name        string
				made, other restartProbe
			}{{"the second", b, a}, {"the first", a, b}} {
				_, err := through.made.authority().Suspend(admin(through.made), &authorityv1.SuspendRequest{Subject: subject, Reason: "two processes: stopped through " + through.name})
				require.NoError(t, err)
				err = through.other.check(bob, restartSeededTarget)
				requireRefused(t, err, codes.PermissionDenied, "a capability of a person suspended through "+through.name+", at the other process")
				require.ErrorContains(t, err, "suspended")
				_, err = sessionv1.NewSessionServiceClient(through.other.wire()).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-bob"})
				require.Error(t, err, "a person suspended through %s signs in at the other process", through.name)
				_, err = through.made.authority().Resume(admin(through.made), &authorityv1.ResumeRequest{Subject: subject, Reason: "two processes: lifted"})
				require.NoError(t, err)
				require.NoError(t, through.other.check(bob, restartSeededTarget), "a suspension lifted through %s still stops the other process", through.name)
			}
			revisions(t, bob, restartSeededTarget)
			agree(t)
		})

		t.Run("a session ended at the first ends what it was issued at the second", func(t *testing.T) {
			session, err := sessionv1.NewSessionServiceClient(a.wire()).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-bob"})
			require.NoError(t, err)
			ofSession := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+session.GetBearer())
			issued, err := a.authority().Issue(ofSession, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.NoError(t, err)
			require.NoError(t, b.check(issued.GetToken(), restartSeededTarget))
			// The session's bearer is admitted by the second process too, and
			// refused there once the first ended the session.
			_, err = b.authority().Issue(ofSession, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.NoError(t, err, "the second process refuses a session the first opened")
			_, err = sessionv1.NewSessionServiceClient(a.wire()).End(ofSession, &sessionv1.EndRequest{})
			require.NoError(t, err)
			requireRefused(t, b.check(issued.GetToken(), restartSeededTarget), codes.Unauthenticated, "the second process, of a capability whose session the first ended")
			_, err = b.authority().Issue(ofSession, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			requireRefused(t, err, codes.Unauthenticated, "the second process, asked to issue to a session the first ended")
			require.NoError(t, b.check(bob, restartSeededTarget), "ending one session ended another's capability")

			// The other way round: a session the second process opened is the
			// first's too, and one the second ended is refused at the first.
			atSecond, err := sessionv1.NewSessionServiceClient(b.wire()).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-bob"})
			require.NoError(t, err)
			ofSecond := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+atSecond.GetBearer())
			current, err := sessionv1.NewSessionServiceClient(a.wire()).Current(ofSecond, &sessionv1.CurrentRequest{})
			require.NoError(t, err, "the first process does not know a session the second opened")
			require.Equal(t, restartBob, current.GetPersonId(), "the first process reads another person from the second's session")
			fromSecond, err := a.authority().Issue(ofSecond, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.NoError(t, err, "the first process refuses to issue to a session the second opened")
			require.NoError(t, b.check(fromSecond.GetToken(), restartSeededTarget))
			_, err = sessionv1.NewSessionServiceClient(b.wire()).End(ofSecond, &sessionv1.EndRequest{})
			require.NoError(t, err)
			requireRefused(t, a.check(fromSecond.GetToken(), restartSeededTarget), codes.Unauthenticated, "the first process, of a capability whose session the second ended")
			_, err = a.authority().Issue(ofSecond, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			requireRefused(t, err, codes.Unauthenticated, "the first process, asked to issue to a session the second ended")
			_, err = sessionv1.NewSessionServiceClient(a.wire()).Current(ofSecond, &sessionv1.CurrentRequest{})
			requireRefused(t, err, codes.Unauthenticated, "the first process, asked who a session the second ended is")
			require.NoError(t, a.check(bob, restartSeededTarget), "ending one session ended another's capability")
		})

		t.Run("a single-use capability spent at one process is spent at the other", func(t *testing.T) {
			for _, spent := range []struct {
				name      string
				at, other restartProbe
			}{{"the first", a, b}, {"the second", b, a}} {
				once, err := hooks.SingleUse(ctx, restartSeededTarget)
				require.NoError(t, err)
				require.NoError(t, spent.at.check(once, restartSeededTarget), "presented once, at %s", spent.name)
				err = spent.other.check(once, restartSeededTarget)
				requireRefused(t, err, codes.Unauthenticated, "a single-use capability spent at "+spent.name+", presented at the other process")
				require.ErrorContains(t, err, "already consumed")
				require.ErrorContains(t, spent.at.check(once, restartSeededTarget), "already consumed")
			}
		})

		t.Run("a delegation revoked through one process stands at neither, and another stands at both", func(t *testing.T) {
			// A module page delivered to the first process while the second
			// serves, on which Bob is seated: what a person delegates is what
			// they hold at a module.
			entry := restartLedger + ".entry"
			deliverModule(t, ctx, a.wire(), h.releaseSigner, conformanceModule{alias: restartLedger, ownerUnaware: true,
				ceilings: []*authorityv1.WorkScopeV1{wireScope(entry, "read")},
				page:     &solutionhost.Frontend{Title: "Ledger", ExposedModule: "./Page", HostContract: 1, Payload: h.pagePayload}, installationRole: domain.NoInstallationRole,
				roles: map[string][]*authorityv1.WorkScopeV1{domain.AdminRole: {wireScope(entry, "read")}, domain.UserRole: {wireScope(entry, "read")}}})
			require.NoError(t, consentModule(ctx, first.svc, first.store, fixtureOrganization, conformanceAlex, restartLedger))
			ledger := b.installations()[restartLedger]
			require.Equal(t, installationv1.Installation_STATUS_ACTIVE, ledger.GetStatus(), "the second process lists the module delivered to the first")
			role(t, b, true, ledger.GetId(), restartBob)
			grantor := map[bool]context.Context{true: a.signIn("dev-bob"), false: b.signIn("dev-bob")}
			as := func(p restartProbe) context.Context { return grantor[p.conn == nil] }
			delegate := func(purpose string) string {
				d, err := a.authority().Delegate(as(a), &authorityv1.DelegateRequest{Module: restartLedger, Purpose: purpose, Scopes: []*authorityv1.WorkScopeV1{wireScope(entry, "read")}})
				require.NoError(t, err, "Bob delegates what he holds at the ledger")
				return d.GetDelegationId()
			}
			standing := func(p restartProbe, id string) bool {
				d, err := p.authority().GetDelegation(as(p), &authorityv1.GetDelegationRequest{DelegationId: id})
				require.NoError(t, err)
				return d.GetActive()
			}
			revoke := func(p restartProbe, id string) {
				_, err := p.authority().RevokeDelegation(as(p), &authorityv1.RevokeDelegationRequest{DelegationId: id})
				require.NoError(t, err)
			}
			stopped, kept := delegate("two processes: revoked through the first"), delegate("two processes: revoked through the second")
			require.True(t, standing(b, stopped) && standing(b, kept), "the second process reads the delegations made through the first")
			revoke(a, stopped)
			require.False(t, standing(b, stopped), "a delegation revoked through the first stands at the second")
			require.True(t, standing(b, kept), "revoking one delegation ended another")
			revoke(b, kept)
			require.False(t, standing(a, kept), "a delegation revoked through the second stands at the first")
			agree(t)
		})

		t.Run("a rotation step taken at the first is the second's: a published key verifies there, the second signs with the promoted key within its follow interval, and a withdrawn key verifies nothing", func(t *testing.T) {
			// One session at each process for the whole rotation: what is
			// held to a key below is never ended by a session's own limits.
			atFirst, atSecond := a.signIn("dev-bob"), b.signIn("dev-bob")
			before, original, err := a.issued(atFirst, restartSeededTarget)
			require.NoError(t, err)
			_, signsAtSecond, err := b.issued(atSecond, restartSeededTarget)
			require.NoError(t, err)
			require.Equal(t, original, signsAtSecond, "the two processes sign with different keys before any rotation")

			next, err := first.svc.PublishNextWorkContextKey(ctx)
			require.NoError(t, err)
			require.Subset(t, b.published(), []string{original, next}, "the second process publishes the key the first published as next")
			_, signs, err := b.issued(atSecond, restartSeededTarget)
			require.NoError(t, err)
			require.Equal(t, original, signs, "a key published as next signed at the second process")

			require.NoError(t, first.svc.PromoteWorkContextKey(ctx))
			promoted := time.Now()
			after, signs, err := a.issued(atFirst, restartSeededTarget)
			require.NoError(t, err)
			require.Equal(t, next, signs)
			require.NoError(t, b.check(after, restartSeededTarget), "the second process refuses what the promoted key signed: it reads the published keys at every check")
			// Until it follows the promotion the second process signs with the
			// key it followed last, which the ring publishes as previous: what
			// it signs is admitted by the first.
			meanwhile, meanwhileKey, err := b.issued(atSecond, restartSeededTarget)
			require.NoError(t, err)
			require.Contains(t, []string{original, next}, meanwhileKey)
			require.NoError(t, a.check(meanwhile, restartSeededTarget), "what the second process signs before it follows the promotion is refused by the first")
			// The one stated wait: a process reads which key signs every
			// replicaKeyFollowInterval (accounts' workContextKeyFollowInterval).
			require.Eventually(t, func() bool {
				_, key, err := b.issued(atSecond, restartSeededTarget)
				return err == nil && key == next
			}, replicaKeyFollowInterval+5*time.Second, 200*time.Millisecond, "the second process does not sign with the promoted key within its follow interval")
			t.Logf("the second process signed with the promoted key %s after the promotion (follow interval %s); in between it signed with %s", time.Since(promoted).Round(100*time.Millisecond), replicaKeyFollowInterval, meanwhileKey)

			require.NoError(t, first.svc.WithdrawWorkContextKey(ctx, original))
			require.NotContains(t, b.published(), original, "the second process still publishes the key the first withdrew")
			requireRefused(t, b.check(before, restartSeededTarget), codes.Unauthenticated, "the second process, of a capability signed by the key the first withdrew")
			require.NoError(t, b.check(after, restartSeededTarget), "withdrawing the previous key refused what the current key signed")
			if meanwhileKey == original {
				requireRefused(t, a.check(meanwhile, restartSeededTarget), codes.Unauthenticated, "what the second process signed with the withdrawn key")
			}
		})
		// What Bob holds from here on is signed by the key that signs now.
		bob, err = b.issue("dev-bob", restartSeededTarget)
		require.NoError(t, err)
		require.NoError(t, a.check(bob, restartSeededTarget))

		t.Run("a member removed from the organisation is issued and admitted nothing, whatever a process's membership cache still says", func(t *testing.T) {
			// The one read of a person's Issue that a replica may answer from
			// a cache is organisation membership (pkg/membership: fresh from
			// another replica's invalidation within a notice, 5 s when the
			// notice is lost, 30 s when the invalidation fails). Here the
			// first process's cache is the worst one: it answers "member" for
			// everybody and never hears of a removal.
			role(t, a, true, was.desk, restartMaya)
			maya := a.signIn("fixture-maya")
			held, err := a.authority().Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.NoError(t, err, "Maya is issued on her role at the desk")
			stale := &everyoneIsAMember{}
			cached, err := membership.New(ctx, cache.NewMemory(), stale)
			require.NoError(t, err)
			WithOrgMembershipCache(cached)
			t.Cleanup(func() { WithOrgMembershipCache(nil); cached.Close() })
			_, err = a.authority().Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.NoError(t, err)
			require.Positive(t, stale.asked.Load(), "the first process's Issue did not read membership through its cache: the case would prove nothing of it")

			require.NoError(t, first.svc.RemoveOrgMember(ctx, conformanceAlex, &gen.RemoveOrgMemberRequest{OrgId: fixtureOrganization, UserId: restartMaya}))
			_, err = a.authority().Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.Error(t, err, "a removed member is issued a capability by a process whose membership cache still names her a member")
			t.Logf("Issue to the removed member, at the process whose cache names her a member: %v", err)
			for name, p := range map[string]restartProbe{"the first process": a, "the second process": b} {
				require.Error(t, p.check(held.GetToken(), restartSeededTarget), "%s admits what a removed member held", name)
			}
			_, err = b.authority().Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: restartSeededTarget})
			require.Error(t, err, "the second process issues to a member the first removed")
			t.Logf("Issue to the removed member, at the second process: %v", err)
			WithOrgMembershipCache(nil)
			agree(t)
		})

		t.Run("a module withdrawn through the first is admitted nothing at the second, before the second's own delivery pass", func(t *testing.T) {
			counter := a.installations()[restartCounter].GetId()
			atCounter := a.atCounter()
			require.NoError(t, b.check(atCounter, restartCounter), "the second process admits a capability addressed to the counter while it is delivered")
			known := a.workload(restartCounter, restartCounter)
			require.NotEqual(t, codes.PermissionDenied, known, "the first process refuses the counter's workload while it is delivered: the case would prove nothing of withdrawing it")
			require.Equal(t, known, b.workload(restartCounter, restartCounter), "the two processes answer the counter's workload differently while it is delivered")
			require.NoError(t, hooks.Uninstall(ctx, counter), "the counter's withdrawal, delivered to the first process")
			for name, p := range map[string]restartProbe{"the first process": a, "the second process": b} {
				require.Error(t, p.check(atCounter, restartCounter), "%s admits a capability addressed to the module the first withdrew", name)
				code := p.workload(restartCounter, restartCounter)
				require.Contains(t, []codes.Code{codes.PermissionDenied, codes.Unavailable}, code, "%s does not refuse the withdrawn module's workload", name)
				t.Logf("%s answered the counter's workload %s while it was delivered and %s once withdrawn", name, known, code)
			}
			_, err := b.authority().Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: atCounter},
				Actor: &authorityv1.WorkloadCredential{Credential: h.credential(restartCounter, restartCounter)}, OperationBindingId: "vault", Audience: restartVault, Operation: "dependency:" + restartSummarize})
			require.Error(t, err, "the second process lets the withdrawn module's workload hop")
			agree(t)
		})

		t.Run("a solution withdrawn through the second is issued and admitted nothing at the first, while the first's audience vocabulary still names it", func(t *testing.T) {
			// The declared solution audiences of the native Work Context mint
			// are a process's memory for up to HostAudienceCacheBound; only
			// the process that applies a withdrawal drops its own. The first
			// process reads them now, and the withdrawal goes to the second.
			audience := business.SolutionAudience(restartFront)
			vocabulary, err := first.svc.HostAudiences(ctx)
			require.NoError(t, err)
			_, named := vocabulary[audience]
			require.True(t, named, "the first process's audience vocabulary does not name %s: the case would prove nothing of it", audience)
			atFront, err := a.issue(restartSeededToken, restartFront)
			require.NoError(t, err)
			require.NoError(t, b.check(atFront, restartFront))

			require.NoError(t, h.withdraw(ctx, b.wire(), restartFront, solutionhost.KindSolution, 2), "the front's withdrawal, delivered to the second process")
			for name, p := range map[string]restartProbe{"the first process": a, "the second process": b} {
				require.Error(t, p.check(atFront, restartFront), "%s admits a capability addressed to the solution the second withdrew", name)
				_, err := p.issue(restartSeededToken, restartFront)
				require.Error(t, err, "%s issues at the solution the second withdrew", name)
			}
			vocabulary, err = first.svc.HostAudiences(ctx)
			require.NoError(t, err)
			_, named = vocabulary[audience]
			require.True(t, named, "the first process's vocabulary dropped the audience at once: nothing was held against a stale one")
			t.Logf("the first process's native audience vocabulary still names %s (bound %s) while its authority interface refuses the solution", audience, business.HostAudienceCacheBound)
			agree(t)
		})

		t.Run("an installation the operator uninstalls through the first is issued and admitted nothing at the second", func(t *testing.T) {
			// Issued now: the withdrawals above moved Acme's revision, which
			// ends what was issued before them at both processes.
			bob, err = b.issue("dev-bob", restartSeededTarget)
			require.NoError(t, err)
			require.NoError(t, a.check(bob, restartSeededTarget))
			require.NoError(t, hooks.Uninstall(ctx, was.desk), "the operator uninstalls the desk, at the first process")
			require.Error(t, b.check(bob, restartSeededTarget), "the second process admits a capability of an installation the first uninstalled")
			_, err = b.issue("dev-bob", restartSeededTarget)
			require.Error(t, err, "the second process issues at an installation the first uninstalled")
			require.NotEqual(t, installationv1.Installation_STATUS_ACTIVE, b.installations()[restartSeededTarget].GetStatus())
			agree(t)
		})

		// Last, because nothing after it can ask the first process: the
		// second is no follower of the first. With the first stopped it goes
		// on deciding from the store, admitting what stands and refusing what
		// was ended, and a change made through it alone takes effect.
		t.Run("the second process goes on deciding once the first is stopped", func(t *testing.T) {
			// The cases above withdrew and uninstalled much; the ledger
			// stands, and Bob is given its user role through the first
			// process while both serve.
			const standing = restartLedger
			ledger := a.installations()[standing]
			require.Equal(t, installationv1.Installation_STATUS_ACTIVE, ledger.GetStatus(), "the ledger no longer stands, so the case would prove only refusals")
			role(t, a, true, ledger.GetId(), restartBob)
			opened, err := sessionv1.NewSessionServiceClient(b.wire()).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: "dev-bob"})
			require.NoError(t, err)
			ofOpened := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+opened.GetBearer())
			before := b.installations()

			first.stop()
			_, err = a.authority().Check(ctx, &authorityv1.CheckRequest{Token: bob, Audience: restartSeededTarget})
			// Its listener and its connection are closed with it: a call is
			// not answered at all.
			require.Contains(t, []codes.Code{codes.Unavailable, codes.Canceled}, status.Code(err), "the first process still answers after it was stopped, so nothing below is the second's alone: %v", err)

			// What stands is admitted: a session opened before the stop, a
			// sign-in after it, an issue and its check.
			issued, err := b.authority().Issue(ofOpened, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: standing})
			require.NoError(t, err, "the second process refuses a standing session at %s once the first is stopped", standing)
			require.NoError(t, b.check(issued.GetToken(), standing))
			again, err := b.issue("dev-bob", standing)
			require.NoError(t, err, "the second process signs nobody in once the first is stopped")
			require.NoError(t, b.check(again, standing))
			// What was ended stays ended.
			require.Error(t, b.check(bob, restartSeededTarget), "the second process admits a capability of the uninstalled installation once the first is stopped")
			_, err = b.issue("dev-bob", restartSeededTarget)
			require.Error(t, err, "the second process issues at the uninstalled installation once the first is stopped")
			after := b.installations()
			require.Len(t, after, len(before))
			for target, inst := range before {
				require.Equal(t, inst.GetStatus(), after[target].GetStatus(), "%s", target)
				require.GreaterOrEqual(t, after[target].GetRevision(), inst.GetRevision(), "%s: its revision went backwards once the first process stopped", target)
			}
			// And a change made through the second alone takes effect there.
			_, err = sessionv1.NewSessionServiceClient(b.wire()).End(ofOpened, &sessionv1.EndRequest{})
			require.NoError(t, err)
			requireRefused(t, b.check(issued.GetToken(), standing), codes.Unauthenticated, "the second process, of a capability whose session it ended with the first stopped")
			require.NoError(t, b.check(again, standing), "ending one session ended another's capability")
			role(t, b, false, ledger.GetId(), restartBob)
			requireRefused(t, b.check(again, standing), codes.PermissionDenied, "the second process, of a capability whose role it revoked with the first stopped")
			_, err = b.issue("dev-bob", standing)
			requireRefused(t, err, codes.PermissionDenied, "the second process, asked to issue on a role it revoked with the first stopped")
		})
	})
}

// accountsReplicaProcess is the helper: a second replica of the host a test of
// two processes started (startReplica), reached as TestAccountsReplicaProcess
// through the package's TestMain (helper_process_test.go). It serves until
// that test closes its stdin.
func accountsReplicaProcess(t *testing.T) {
	path := os.Getenv(replicaProcessEnv)
	require.NotEmpty(t, path, "%s names the file a replica reads its start from", replicaProcessEnv)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var start replicaStart
	require.NoError(t, json.Unmarshal(raw, &start))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	h := hostOf(t, ctx, start.Configuration, start.Pods)
	p := h.serve(t)
	defer func() {
		p.stop()
		service = nil
	}()
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		follow := time.NewTicker(replicaKeyFollowInterval)
		defer follow.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-follow.C:
				if err := p.svc.FollowWorkContextKeyring(ctx); err != nil && ctx.Err() == nil {
					fmt.Fprintf(os.Stderr, "replica: could not read which Work Context key signs: %v\n", err)
				}
			}
		}
	}()
	defer func() { cancel(); <-followed }()

	_, err = fmt.Fprintln(os.Stdout, replicaReady+strconv.Itoa(int(p.port)))
	require.NoError(t, err)
	stdin := bufio.NewReader(os.Stdin)
	for {
		if _, err := stdin.ReadByte(); err != nil {
			return
		}
	}
}
