//go:build !pure

package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra/storetx"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

// Inject the store failure after the row is written, while the activation
// transaction still holds all preceding team, grant and audit changes.
func (f *installFaults) CreateTeam(ctx context.Context, team *gen.Team) error {
	if err := f.PostgresStore.CreateTeam(ctx, team); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := "team:" + team.Name
	err := f.next[key]
	delete(f.next, key)
	return err
}

func TestHostedSolutionApp(t *testing.T) {
	withHostInterfaceFixture(t, testHostedSolutionApp)
}

func testHostedSolutionApp(t *testing.T, h reviewedClosureHarness) {
	const target, audience = "app-desk", "app-items"
	const method = "/items.v1.Items/ListItems"
	const kind = "app-items.item"
	scope := wireScope(kind, "read")
	deliverModule(t, h.ctx, h.conn, h.signer, conformanceModule{alias: audience, installationRole: domain.NoInstallationRole,
		ceilings: []*authorityv1.WorkScopeV1{scope}, methods: []*compositionv1.MethodPolicyV1{{Method: method, Requires: []*authorityv1.WorkScopeV1{scope}}}})
	require.NoError(t, consentModule(h.ctx, h.svc, h.store, fixtureOrganization, conformanceAlex, audience))
	note := wireScope("app-desk.note", "read")
	solution := conformanceSolution{alias: target, generation: 1, ceilings: []*authorityv1.WorkScopeV1{note},
		roles:    map[string][]*authorityv1.WorkScopeV1{domain.AdminRole: {scope, note}, domain.UserRole: {scope, note}, domain.SolutionRole: {scope, note}},
		bindings: []solutionhost.AuthorityBinding{{ID: "items", Audience: audience, Operations: map[string][]string{"invoke": {kind + ":read"}}}},
		prepare: func(m *solutionhost.ModuleManifest) {
			actions := []solutionhost.AppAction{
				{Label: "List items", Operation: "item.list", Call: &solutionhost.AppCall{Binding: "items", Audience: audience, Procedure: method, Input: "empty", Scopes: []string{kind + ":read"}}},
			}
			m.Apps = []solutionhost.SolutionApp{
				{Solution: target, Name: "browse", Title: "Browse", Actions: actions},
				{Solution: target, Name: "review", Title: "Review", Actions: actions},
			}
		}}
	deliverSolution(t, h.ctx, h.conn, h.signer, solution)
	inst, err := installConformanceSolution(h.ctx, h.svc, h.core, target, "", conformanceAlex)
	require.NoError(t, err)
	team := teamNamed(t, h.ctx, h.svc, fixtureOrganization, "Finance")
	installationRole := authority.RoleRequest{Organization: fixtureOrganization, InstallationID: inst.ID, Role: "user", TeamID: team}
	_, err = h.core.GrantRoleAsHost(h.ctx, installationRole)
	require.NoError(t, err)
	signIn := func(token string) string {
		session, err := sessionv1.NewSessionServiceClient(h.conn).SignIn(h.ctx, &sessionv1.SignInRequest{FixtureToken: token})
		require.NoError(t, err)
		return "Bearer " + session.GetBearer()
	}
	manager, user := signIn("fixture-alex"), signIn("fixture-maya")
	handler := newAppHandler(h.svc)
	person := func(bearer string) authority.Person {
		req := httptest.NewRequest("POST", solutionAppsPath, nil)
		req.Header.Set("Authorization", bearer)
		_, who, err := handler.person(req)
		require.NoError(t, err)
		return who
	}
	restricted := signIn("fixture-maya")
	_, err = h.core.OpenRoleView(h.ctx, person(user), authority.RoleViewRequest{
		Organization: fixtureOrganization, InstallationID: inst.ID, SessionID: person(restricted).SessionID, Roles: []string{"user"}})
	require.NoError(t, err)
	type fields = map[string]any
	postAt := func(bearer, installation string, body fields, want int) []byte {
		t.Helper()
		if body["kind"] != "check-legacy" {
			body["installationId"] = installation
		}
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		req := httptest.NewRequest("POST", solutionAppsPath, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Codefly-App-Actor", h.edgeCredential)
		req.Header.Set("Authorization", bearer)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if want == 404 {
			require.Equal(t, "ordinary/v1", w.Header().Get("X-Codefly-App-Access"))
		}
		require.Equal(t, want, w.Code, "%v %s", body["kind"], w.Body.String())
		return w.Body.Bytes()
	}
	post := func(bearer string, body fields, want int) []byte {
		t.Helper()
		return postAt(bearer, inst.ID, body, want)
	}
	view := func(bearer string, body fields) appView {
		t.Helper()
		data := post(bearer, body, 200)
		require.NotContains(t, string(data), method)
		var v appView
		require.NoError(t, json.Unmarshal(data, &v))
		return v
	}
	// The issuer is the last line of enforcement for a direct caller or
	// a capability admitted just before a protected installation activates.
	legacyIssue := func(page, destination string) (*authorityv1.IssueResponse, error) {
		req := &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: destination, PageTarget: page}
		if page != "" {
			req.Actor = &authorityv1.WorkloadCredential{Credential: h.edgeCredential}
		}
		return authorityv1.NewAuthorityServiceClient(h.conn).Issue(metadata.AppendToOutgoingContext(h.ctx, "authorization", user), req)
	}
	_, err = legacyIssue("", target)
	require.NoError(t, err)
	prior, err := legacyIssue(target, audience)
	require.NoError(t, err)
	_, _, _, err = h.core.CheckMethod(h.ctx, prior.Token, audience, method, false)
	require.NoError(t, err)
	legacy := fields{"kind": "check-legacy", "target": target}
	require.NoError(t, h.store.RequireOrdinaryInstallations(h.ctx))
	// Model a disabled peer sharing this store through the transition.
	disabled := newAppHandler(h.svc)
	disabled.enabled = false
	enabled := handler
	handler = disabled
	post(manager, fields{"kind": "inspect"}, 404)
	require.JSONEq(t, `{"protected":false}`, string(post(user, legacy, 200)))
	handler = enabled
	post(user, fields{"kind": "inspect"}, 404)
	post(restricted, fields{"kind": "inspect"}, 404)
	require.JSONEq(t, `{"protected":false}`, string(post(user, legacy, 200)))
	collision, err := h.svc.CreateTeam(h.ctx, conformanceAlex, &gen.CreateTeamRequest{OrgId: fixtureOrganization, Name: target + ".review.admin"})
	require.NoError(t, err)
	preview := view(manager, fields{"kind": "inspect"})
	require.NotEmpty(t, preview.AvailableDigest)
	activation := fields{"kind": "activate", "digest": preview.AvailableDigest, "revision": 0, "installationRevision": preview.InstallationRevision}
	teamCount := func() int {
		t.Helper()
		var n int
		require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
			teams, err := h.store.ListTeams(ctx, fixtureOrganization, "")
			n = len(teams)
			return err
		}))
		return n
	}
	before := teamCount()
	h.faults.failOnce("team:"+target+".review.user", errors.New("failed to save a team"))
	post(manager, activation, 503)
	require.Equal(t, before, teamCount())
	require.NoError(t, h.store.RequireOrdinaryInstallations(h.ctx))
	require.Equal(t, 0, h.journalled(t, string(business.EventAuthorityAppAccessChanged), slices.Values([]string{fixtureOrganization})))
	p := view(manager, activation)
	require.Equal(t, before+4, teamCount())
	checkEmptyTeams := func(grants []domain.AppGrant, upgrade bool) {
		t.Helper()
		require.Len(t, grants, 4)
		require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
			teams, err := h.svc.Store().ListTeams(ctx, fixtureOrganization, "")
			if err != nil {
				return err
			}
			names := map[string]string{}
			for _, entry := range teams {
				names[entry.Id] = entry.Name
			}
			seen := map[string]bool{}
			for _, g := range grants {
				key := target + "." + g.App + "." + g.Role
				require.False(t, seen[key])
				seen[key] = true
				require.NotEqual(t, team, g.Team)
				require.NotEqual(t, collision.Team.Id, g.Team)
				if upgrade || key == collision.Team.Name {
					require.Contains(t, names[g.Team], key+" (")
				} else {
					require.Equal(t, key, names[g.Team])
				}
				members, err := h.svc.Store().ListTeamMembers(ctx, g.Team)
				if err != nil {
					return err
				}
				require.Empty(t, members)
			}
			for _, app := range []string{"browse", "review"} {
				for _, role := range []string{"user", "admin"} {
					require.True(t, seen[target+"."+app+"."+role])
				}
			}
			return nil
		}))
	}
	for _, route := range []struct{ page, destination string }{{target, audience}, {"", target}, {"", audience}} {
		_, err = legacyIssue(route.page, route.destination)
		require.Error(t, err, "no legacy issuance via %q to %q", route.page, route.destination)
	}
	_, _, _, err = h.core.CheckMethod(h.ctx, prior.Token, audience, method, false)
	require.Error(t, err, "a previously issued page credential must stop working")
	checkEmptyTeams(p.Grants, false)
	initial := slices.Clone(p.Grants)
	require.Error(t, h.store.RequireOrdinaryInstallations(h.ctx))
	handler = disabled
	post(manager, fields{"kind": "inspect"}, 403)
	post(user, fields{"kind": "open", "app": "browse"}, 403)
	require.JSONEq(t, `{"protected":true}`, string(post(user, legacy, 200)))
	require.JSONEq(t, `{"protected":true}`, string(post("", legacy, 200)))
	handler = enabled
	post(restricted, fields{"kind": "inspect"}, 403)
	require.JSONEq(t, `{"protected":true}`, string(post(user, legacy, 200)))
	open := fields{"kind": "open", "app": "browse"}
	post(user, open, 403)
	// Install the same signed target for a second organization. An ordinary
	// installation remains ordinary there, and neither manager may even
	// inspect the other installation, regardless of the local feature flag.
	{
		other := signIn("fixture-zoe")
		caller := person(other)
		require.Equal(t, globexOrganization, caller.Organization)
		require.NoError(t, consentModule(h.ctx, h.svc, h.store, globexOrganization, conformanceZoe, audience))
		approval, err := h.core.Review(h.ctx, caller, globexOrganization, target)
		require.NoError(t, err)
		approval.OperationID = business.NewIDString()
		second, err := h.svc.InstallAuthoritySolution(h.ctx, caller, globexOrganization, target, "", conformanceZoe, &approval)
		require.NoError(t, err)
		require.NotEqual(t, inst.ID, second.ID)
		for _, peer := range []*appHandler{disabled, enabled} {
			handler = peer
			require.JSONEq(t, `{"protected":false}`, string(post(other, legacy, 200)))
			require.JSONEq(t, `{"protected":true}`, string(post(user, legacy, 200)))
			post(other, fields{"kind": "inspect"}, 403)
			postAt(manager, second.ID, fields{"kind": "inspect"}, 403)
			post(other, fields{"kind": "open", "app": "browse"}, 403)
			postAt(user, second.ID, fields{"kind": "open", "app": "browse"}, 403)
		}
		handler = disabled
		postAt(other, second.ID, fields{"kind": "inspect"}, 404)
		handler = enabled
		var otherView appView
		require.NoError(t, json.Unmarshal(postAt(other, second.ID, fields{"kind": "inspect"}, 200), &otherView))
		require.Equal(t, second.ID, otherView.InstallationID)
		require.True(t, otherView.Manager)
		require.False(t, otherView.Protected)
		require.Empty(t, otherView.Grants)
		require.Equal(t, p.Digest, otherView.AvailableDigest)
	}
	// Membership changes on a provisioned team are visible in the same
	// session. Matching a reserved display name alone does nothing.
	join := func(id string) {
		t.Helper()
		require.NoError(t, h.svc.AddTeamMember(h.ctx, conformanceAlex, &gen.AddTeamMemberRequest{TeamId: id, UserId: conformanceMaya, Role: gen.TeamRole_TEAM_ROLE_MEMBER}))
	}
	join(collision.Team.Id)
	post(user, fields{"kind": "open", "app": "review"}, 403)
	reader := teamNamed(t, h.ctx, h.svc, fixtureOrganization, target+".browse.user")
	join(reader)
	require.NotEmpty(t, view(user, open).Apps[0].Actions[0].Ticket)
	require.NoError(t, h.svc.RemoveTeamMember(h.ctx, conformanceAlex, &gen.RemoveTeamMemberRequest{TeamId: reader, UserId: conformanceMaya}))
	post(user, open, 403)
	grant := func(kind, role string) fields {
		return fields{"kind": kind, "app": "browse", "team": team, "role": role, "digest": p.Digest, "revision": p.Revision}
	}
	p = view(manager, grant("grant", "admin"))
	require.Empty(t, view(user, open).Apps[0].Actions[0].Ticket)
	post(user, grant("grant", "user"), 403)
	p = view(manager, grant("grant", "user"))
	handler = newAppHandler(h.svc)
	run := func() fields {
		t.Helper()
		ticket := view(user, open).Apps[0].Actions[0].Ticket
		require.NotEmpty(t, ticket)
		return fields{"kind": "run", "app": "browse", "operation": "item.list", "ticket": ticket, "digest": p.Digest, "revision": p.Revision}
	}
	first := run()
	var issue struct {
		Token     string
		AppAccess string
	}
	require.NoError(t, json.Unmarshal(post(user, first, 200), &issue))
	require.Equal(t, "team-grants/v1", issue.AppAccess)
	_, _, _, err = h.core.CheckMethod(h.ctx, issue.Token, audience, method, false)
	require.NoError(t, err)
	_, _, _, err = h.core.CheckMethod(h.ctx, issue.Token, audience, method, false)
	require.Error(t, err, "the issued credential itself is single use")
	post(user, first, 403)
	stale := run()
	p = view(manager, grant("revoke", "user"))
	post(user, stale, 409)
	require.Empty(t, view(user, open).Apps[0].Actions[0].Ticket)
	require.Equal(t, 8, h.journalled(t, string(business.EventAuthorityAppAccessChanged), slices.Values([]string{fixtureOrganization})))
	require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
		var replayAndStale, selfGrant int
		err := storetx.Tx(ctx).QueryRow(ctx, `SELECT
		       count(*) FILTER (WHERE payload->>'decision'='app.run' AND payload->>'operation'='item.list'),
		       count(*) FILTER (WHERE payload->>'decision'='app.grant')
		    FROM public.audit_events WHERE event_type=$1 AND payload->>'installation'=$2
		      AND payload->>'app'='browse' AND actor_id=$3 AND payload->>'reason' <> ''
		      AND NOT (payload ? 'ticket') AND NOT (payload ? 'token')`,
			string(business.EventAuthorityDecisionRefused), inst.ID, conformanceMaya).Scan(&replayAndStale, &selfGrant)
		if err == nil {
			require.Equal(t, 2, replayAndStale)
			require.Equal(t, 1, selfGrant)
		}
		return err
	}))
	require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
		var count int
		err := storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events WHERE event_type=$1 AND payload->>'installation'=$2 AND payload->>'app'='browse' AND payload->>'operation'='item.list' AND payload->>'digest'=$3`,
			string(business.EventWorkContextChildSession), inst.ID, p.Digest).Scan(&count)
		if err == nil {
			require.Equal(t, 1, count)
		}
		return err
	}))

	// Even with identical operations and both user grants, a ticket for
	// one app cannot be presented at its sibling. Suspending one leaves
	// the other usable under the same session.
	p = view(manager, grant("grant", "user"))
	review := fields{"kind": "open", "app": "review"}
	post(user, review, 403)
	otherGrant := grant("grant", "user")
	otherGrant["app"] = "review"
	p = view(manager, otherGrant)
	swapped := run()
	swapped["app"] = "review"
	post(user, swapped, 403)
	require.NotEmpty(t, view(user, review).Apps[0].Actions[0].Ticket)
	var outstanding struct{ Token string }
	require.NoError(t, json.Unmarshal(post(user, run(), 200), &outstanding))
	require.NotEmpty(t, outstanding.Token)
	suspension := func(kind string) fields {
		return fields{"kind": kind, "app": "browse", "digest": p.Digest, "revision": p.Revision}
	}
	p = view(user, suspension("suspend"))
	require.Empty(t, view(user, open).Apps[0].Actions[0].Ticket)
	_, _, _, err = h.core.CheckMethod(h.ctx, outstanding.Token, audience, method, false)
	require.Error(t, err, "suspension invalidates a minted but unused credential")
	post(user, suspension("resume"), 403)
	require.NotEmpty(t, view(user, review).Apps[0].Actions[0].Ticket)
	p = view(manager, suspension("resume"))

	// An app grant alone never restores an installation right.
	_, err = h.core.RevokeRole(h.ctx, person(manager), installationRole)
	require.NoError(t, err)
	post(user, open, 403)
	post(user, review, 403)
	_, err = h.core.GrantRole(h.ctx, person(manager), installationRole)
	require.NoError(t, err)
	p = view(manager, fields{"kind": "inspect"})

	// A signed delivery may arrive before its installation upgrade. Neither
	// delivery nor the upgrade itself should transfer the previous grants.
	beforeUpgrade := run()
	solution.generation++
	// Unchanged rights reconverge automatically. Widen the admin role so
	// this installation must explicitly approve the new generation first.
	wider := wireScope("app-desk.note", "read", "write")
	solution.ceilings = []*authorityv1.WorkScopeV1{wider}
	solution.roles[domain.AdminRole] = []*authorityv1.WorkScopeV1{scope, wider}
	deliverSolution(t, h.ctx, h.conn, h.signer, solution)
	approved, err := h.core.ApprovedDeclaration(h.ctx, inst)
	require.NoError(t, err)
	require.Equal(t, uint64(1), approved.Generation)
	post(user, open, 409)
	candidate := view(manager, fields{"kind": "inspect"})
	require.True(t, candidate.Protected)
	require.NotEmpty(t, candidate.AvailableDigest)
	require.NotEqual(t, p.Digest, candidate.AvailableDigest)
	require.Empty(t, candidate.Grants)
	approve := fields{"kind": "activate", "digest": candidate.AvailableDigest, "revision": p.Revision, "installationRevision": candidate.InstallationRevision}
	post(manager, approve, 409)
	upgraded, err := installConformanceSolution(h.ctx, h.svc, h.core, target, "", conformanceAlex)
	require.NoError(t, err)
	require.Equal(t, inst.ID, upgraded.ID)
	post(manager, approve, 409)
	refreshed := view(manager, fields{"kind": "inspect"})
	require.NotEqual(t, candidate.InstallationRevision, refreshed.InstallationRevision)
	approve["installationRevision"] = refreshed.InstallationRevision
	h.svc.EnableSolutionApps()
	rpc := authorityv1.NewAuthorityServiceClient(h.conn)
	// Refused RPCs must be visible in the verified caller's journal, even
	// when a request names a different organization.
	refusals := func() int {
		var n int
		require.NoError(t, h.store.WithControlPlane(h.ctx, func(ctx context.Context) error {
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT count(*) FROM public.audit_events
				WHERE event_type=$1 AND org_id=$2 AND actor_id=$3 AND payload->>'installation'=$4
				AND payload->>'decision' IN ('app.review','app.change','app.activate')
				AND NOT (payload ? 'ticket') AND NOT (payload ? 'token')`,
				string(business.EventAuthorityDecisionRefused), fixtureOrganization, conformanceMaya, inst.ID).Scan(&n)
		}))
		return n
	}
	count := refusals()
	memberCtx := metadata.AppendToOutgoingContext(h.ctx, "authorization", user)
	_, err = rpc.AppAccess(memberCtx, &authorityv1.AppAccessRequest{
		EdgeCredential: h.edgeCredential, OrganizationId: "other", InstallationId: inst.ID,
	})
	require.Error(t, err)
	require.Equal(t, count+1, refusals())
	for _, kind := range []string{"grant", "activate"} {
		_, err = rpc.ChangeAppAccess(memberCtx, &authorityv1.ChangeAppAccessRequest{
			Kind: kind, EdgeCredential: h.edgeCredential, OrganizationId: fixtureOrganization, InstallationId: inst.ID,
			Revision: p.Revision, Digest: candidate.AvailableDigest, InstallationRevision: refreshed.InstallationRevision,
		})
		require.Error(t, err)
	}
	require.Equal(t, count+3, refusals())
	approvedApps, rpcErr := rpc.ChangeAppAccess(metadata.AppendToOutgoingContext(h.ctx, "authorization", manager), &authorityv1.ChangeAppAccessRequest{
		Kind: "activate", EdgeCredential: h.edgeCredential, OrganizationId: fixtureOrganization, InstallationId: inst.ID,
		Revision: p.Revision, Digest: candidate.AvailableDigest, InstallationRevision: refreshed.InstallationRevision,
	})
	require.NoError(t, rpcErr)
	require.Len(t, approvedApps.Grants, 4)
	after := view(manager, fields{"kind": "inspect"})
	require.Equal(t, approvedApps.Revision, after.Revision)
	require.True(t, after.Protected)
	require.Equal(t, candidate.AvailableDigest, after.Digest)
	checkEmptyTeams(after.Grants, true)
	for _, g := range after.Grants {
		for _, old := range initial {
			require.NotEqual(t, old.Team, g.Team)
		}
	}
	post(manager, approve, 409)
	require.ElementsMatch(t, after.Grants, view(manager, fields{"kind": "inspect"}).Grants)
	post(user, beforeUpgrade, 409)
	post(user, open, 403)
	require.JSONEq(t, `{"protected":true}`, string(post(user, legacy, 200)))
}
