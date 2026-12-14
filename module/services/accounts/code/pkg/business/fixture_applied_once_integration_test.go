//go:build !pure

package business_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"accounts/fixtures"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra/storetx"
)

// A host applies its selected fixture at every start. Over a store an earlier
// start already applied it to, the next one writes nothing: the
// organisation's authorization revision does not move (so a restart ends no
// capability) and a person an administrator took off a team is not put back.
// An edited fixture is applied again, and so is one whose store was emptied.
func TestAFixtureIsAppliedToAStoreOnce(t *testing.T) {
	clearData(t)
	ctx := testCtx
	fixturePath := filepath.Join(t.TempDir(), "applied-once.yaml")
	t.Setenv("DEV_FIXTURE_PATH", fixturePath)
	write := func(teams string) {
		t.Helper()
		require.NoError(t, os.WriteFile(fixturePath, []byte(fmt.Sprintf(`users:
  - {email: owner@once.test, provider: email, provider_id: fixture-once-owner}
  - {email: jane@once.test, provider: email, provider_id: fixture-once-jane}
organizations:
  - name: Applied Once Org
    owner: owner@once.test
    members:
      - {email: jane@once.test, role: member}
teams:
%s`, teams)), 0o600))
	}
	const desk = "  - {name: Desk, org: Applied Once Org, members: [jane@once.test]}\n"
	write(desk)
	require.NoError(t, fixtures.Seed(ctx, testService, "applied-once"))
	owner, jane := seededUUIDFor(t, ctx, "fixture-once-owner"), seededUUIDFor(t, ctx, "fixture-once-jane")
	orgID := seededOrgIDFor(t, ctx, owner, "Applied Once Org")

	revision := func() (revision int64) {
		t.Helper()
		require.NoError(t, testStore.WithControlPlane(ctx, func(ctx context.Context) error {
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT revision FROM public.organization_authorization_revisions WHERE org_id = $1`, orgID).Scan(&revision)
		}))
		return revision
	}
	onTeam := func(team string) (member bool) {
		t.Helper()
		require.NoError(t, testStore.WithControlPlane(ctx, func(ctx context.Context) error {
			return storetx.Tx(ctx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.team_members m JOIN public.teams t ON t.id = m.team_id
				WHERE t.org_id = $1 AND t.name = $2 AND m.user_id = $3)`, orgID, team, jane).Scan(&member)
		}))
		return member
	}
	require.True(t, onTeam("Desk"), "the fixture seats Jane on the desk team")
	var deskID string
	require.NoError(t, testStore.WithControlPlane(ctx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT id::text FROM public.teams WHERE org_id = $1 AND name = 'Desk'`, orgID).Scan(&deskID)
	}))
	require.NoError(t, testService.RemoveTeamMember(ctx, owner, &gen.RemoveTeamMemberRequest{TeamId: deskID, UserId: jane}))
	require.False(t, onTeam("Desk"))
	before := revision()

	// The next start, over the same fixture.
	require.NoError(t, fixtures.Seed(ctx, testService, "applied-once"))
	require.Equal(t, before, revision(), "a start over a store the fixture was applied to moved the organisation's authorization revision")
	require.False(t, onTeam("Desk"), "a start put back a person an administrator took off a team")
	require.Equal(t, jane, seededUUIDFor(t, ctx, "fixture-once-jane"))

	// An edited fixture is applied again, over what stands.
	write(desk + "  - {name: Shelf, org: Applied Once Org, members: [jane@once.test]}\n")
	require.NoError(t, fixtures.Seed(ctx, testService, "applied-once"))
	require.True(t, onTeam("Shelf"), "an edited fixture is applied")
	require.True(t, onTeam("Desk"), "and applies the whole part it states")

	// An emptied store holds nothing applied: the same fixture seeds it.
	clearData(t)
	require.NoError(t, fixtures.Seed(ctx, testService, "applied-once"))
	require.NotEmpty(t, seededUUIDFor(t, ctx, "fixture-once-jane"))
}
