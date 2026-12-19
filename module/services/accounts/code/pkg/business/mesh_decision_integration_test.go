//go:build !pure

package business_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/stretchr/testify/require"
)

const meshRead = "/demo.Reports/Read"

// Use a real Accounts team as the only grant. Keep the same signed credential
// across membership removal so a cached or signature-only check would fail.
func meshReader(t *testing.T) (alias, org, token, listOnly string, revoke func()) {
	t.Helper()
	clearData(t)
	withAuthorityCore(t)
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	alias = uniqueAlias("reports")
	admin, org := mustUserAndOrg(t, testCtx, alias+"@example.test", alias, "Reports")
	person := mustMember(t, admin, org, "reader-"+alias+"@example.test", "reader-"+alias)
	team, err := testService.CreateTeam(testCtx, admin, &gen.CreateTeamRequest{OrgId: org, Name: "reviewers"})
	require.NoError(t, err)
	require.NoError(t, testService.AddTeamMember(testCtx, admin, &gen.AddTeamMemberRequest{TeamId: team.Team.Id, UserId: person, Role: gen.TeamRole_TEAM_ROLE_MEMBER}))
	granted := authority.Scopes{{ResourceKind: alias + ".report", Actions: []string{"list", "read"}}}
	read := authority.Scopes{{ResourceKind: alias + ".report", Actions: []string{"read"}}}
	_, err = core.ApplyModule(testCtx, domain.Module{Name: alias, Principal: alias, Kind: domain.KindSolution, Generation: 1, OwnerAware: true,
		Enforcement: domain.EnforcementHop, InstallationRole: domain.SolutionRole, ResourceKinds: granted,
		Roles:   map[string][]*basev1.WorkScopeV1{domain.AdminRole: granted, domain.UserRole: granted, domain.SolutionRole: granted},
		Methods: map[string]domain.MethodPolicy{meshRead: {Requires: read}},
	})
	require.NoError(t, err)
	m, err := core.Composed(testCtx, alias)
	require.NoError(t, err)
	digest, err := authority.OfferDigest(m)
	require.NoError(t, err)
	inst := domain.Installation{ID: business.NewIDString(), Organization: org, Target: alias, Status: domain.Active, Revision: 1, AgentRole: domain.NoInstallationRole,
		PrincipalID: business.NewIDString(), InstalledBy: admin, Consent: domain.ConsentReceipt{OperationID: business.NewIDString(), Intent: "install", Revision: 1, Generation: 1, Digest: digest}}
	require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error {
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		return tx.PutRoleGrant(domain.RoleGrant{InstallationID: inst.ID, Role: domain.UserRole, TeamID: team.Team.Id})
	}))
	t.Cleanup(func() {
		inst.Status = domain.Revoked
		require.NoError(t, testStore.AuthorityCore().Write(testCtx, func(tx authority.Tx) error { return tx.PutInstallation(inst) }))
	})
	reader := authority.Person{ID: person, Organization: org}
	issue := func(action string) string {
		t.Helper()
		// The team role applies only to this installation's own reports.
		scope := authority.Scopes{{ResourceKind: alias + ".report", ResourceOwnerId: inst.PrincipalID, Actions: []string{action}}}
		issued, err := core.IssueForPerson(testCtx, reader, authority.IssueRequest{Audience: alias, Scopes: scope})
		require.NoError(t, err)
		return issued.Token
	}
	return alias, org, issue("read"), issue("list"), func() {
		require.NoError(t, testService.RemoveTeamMember(testCtx, admin, &gen.RemoveTeamMemberRequest{TeamId: team.Team.Id, UserId: person}))
	}
}

func meshRecords(t *testing.T, org, alias string) map[string]string {
	t.Helper()
	return meshMethodRecords(t, org, alias, meshRead)
}

func meshMethodRecords(t *testing.T, org, alias, method string) map[string]string {
	t.Helper()
	rows, _, _, err := testService.QueryAuditLog(testCtx, business.AuditQuery{OrgID: org, PlatformEventsOnly: org == "", EventType: string(business.EventAuthorityMeshDecision), PayloadContains: map[string]any{"audience": alias}, PageSize: 50})
	require.NoError(t, err)
	result := map[string]string{}
	for _, row := range rows {
		require.Equal(t, row.ResourceID, row.Payload["decision_id"])
		require.Equal(t, method, row.Payload["method"])
		require.NotContains(t, row.Payload, "token")
		if org == "" {
			require.NotContains(t, row.Payload, "owner")
		}
		result[row.ResourceID] = fmt.Sprint(row.Payload["outcome"])
	}
	return result
}

func TestMeshDecisionAudit(t *testing.T) {
	alias, org, token, listOnly, revoke := meshReader(t)
	check := func(bearer string, want bool) string {
		id, allowed, err := testService.CheckMeshMethod(testCtx, bearer, alias, meshRead)
		require.NoError(t, err)
		require.Equal(t, want, allowed)
		return id
	}
	unsigned := check("", false)
	require.Equal(t, "refused", meshRecords(t, "", alias)[unsigned])
	limited := check(listOnly, false)
	require.Equal(t, "refused", meshRecords(t, org, alias)[limited])
	id := check(token, true)
	require.Equal(t, "admitted", meshRecords(t, org, alias)[id])
	revoke()
	denied := check(token, false)
	// Membership invalidation can fail verification before the core attests a tenant.
	require.Equal(t, "refused", meshRecords(t, "", alias)[denied])
}

// Fail just the commit of an otherwise admitted request, after Authority
// has decided. This switch is local to the test, never an HTTP header.
type meshAuditWriter struct {
	business.TxAuditEmitter
	fail    atomic.Bool
	blocked atomic.Int32
}

func (w *meshAuditWriter) EmitTx(ctx context.Context, entry business.AuditEntry) error {
	if w.fail.Load() && entry.EventType == business.EventAuthorityMeshDecision && entry.Payload["outcome"] == "admitted" {
		w.blocked.Add(1)
		return errors.New("unavailable audit writer")
	}
	return w.TxAuditEmitter.EmitTx(ctx, entry)
}

func meshAuditService(t *testing.T) (*business.Service, *meshAuditWriter) {
	t.Helper()
	svc, err := business.NewService(testStore)
	require.NoError(t, err)
	keyID, key := hostSigningKey(t)
	require.NoError(t, svc.ConfigureAuthorityCore(testCtx, "https://accounts.example.test", keyID, key))
	t.Cleanup(svc.UnconfigureAuthorityCoreForTest)
	durable, err := business.NewDurableAuditEmitter(testStore, testStore)
	require.NoError(t, err)
	t.Cleanup(durable.Close)
	writer := &meshAuditWriter{TxAuditEmitter: durable}
	svc.SetAuditEmitter(writer)
	return svc, writer
}

func TestMeshDecisionRequiresAudit(t *testing.T) {
	alias, _, token, _, _ := meshReader(t)
	svc, writer := meshAuditService(t)
	core, err := svc.AuthorityCore()
	require.NoError(t, err)
	_, _, refusal, err := core.CheckMethod(testCtx, token, alias, meshRead, false)
	require.NoError(t, err)
	require.NoError(t, refusal)
	writer.fail.Store(true)
	for _, emitter := range []business.AuditEmitter{nil, writer} {
		svc.SetAuditEmitter(emitter)
		id, allowed, err := svc.CheckMeshMethod(testCtx, token, alias, meshRead)
		require.ErrorIs(t, err, business.ErrAuthorityDecisionUnrecorded)
		require.Empty(t, id)
		require.False(t, allowed)
	}
	require.Equal(t, int32(1), writer.blocked.Load())
}
