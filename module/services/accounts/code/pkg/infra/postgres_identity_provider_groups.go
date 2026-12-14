package infra

// Teams fed by identity-provider groups: which team of an organization
// follows which group (migration 84), and the host's directory as the
// authority core's versioned group feed writes it (migration 89): the answer
// last applied to a person, the organization's baseline, and the membership
// rows the core decided. Every method runs on the caller's transaction; the
// feed's is WithIdentityProviderGroupFeed, which the core's own write joins.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/core/wool"
	"github.com/jackc/pgx/v5"

	"accounts/pkg/business"
)

var _ business.IdentityProviderGroupStore = (*PostgresStore)(nil)

// MapIdentityProviderGroup makes team follow group in organization orgID. The
// composite reference to teams refuses a team of another organization, and
// one group feeds one team: a group that already feeds another team is
// refused, never moved.
func (s *PostgresStore) MapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) error {
	w := wool.Get(ctx).In("MapIdentityProviderGroup")
	tag, err := s.getQueryExecutor(ctx).Exec(ctx, `
		INSERT INTO identity_provider_group_teams (org_id, group_name, team_id)
		SELECT t.org_id, $2, t.id FROM teams t WHERE t.id = $3 AND t.org_id = $1
		ON CONFLICT DO NOTHING`, orgID, group, teamID)
	if err != nil {
		return w.Wrapf(err, "failed to map the group to the team")
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	// Nothing was written: the mapping stands already, the team is not one of
	// this organization's, or the group feeds another team. Tell them apart,
	// so neither a foreign team nor a second team is answered as mapped.
	var own bool
	var feeds *string
	if err := s.getQueryExecutor(ctx).QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM teams WHERE id = $2 AND org_id = $1),
		       (SELECT team_id::text FROM identity_provider_group_teams WHERE org_id = $1 AND group_name = $3)`, orgID, teamID, group).Scan(&own, &feeds); err != nil {
		return w.Wrapf(err, "failed to read the team")
	}
	switch {
	case !own:
		return business.ErrIdentityProviderGroupTeamNotInOrganization
	case feeds != nil && *feeds != teamID:
		return business.ErrIdentityProviderGroupFeedsAnotherTeam
	}
	return nil
}

// UnmapIdentityProviderGroup stops team following group and reports whether
// it did follow it.
func (s *PostgresStore) UnmapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) (bool, error) {
	tag, err := s.getQueryExecutor(ctx).Exec(ctx, `
		DELETE FROM identity_provider_group_teams WHERE org_id = $1 AND group_name = $2 AND team_id = $3`, orgID, group, teamID)
	if err != nil {
		return false, wool.Get(ctx).In("UnmapIdentityProviderGroup").Wrapf(err, "failed to unmap the group from the team")
	}
	return tag.RowsAffected() > 0, nil
}

// ListIdentityProviderGroupTeams lists organization orgID's mappings, by
// group then team.
func (s *PostgresStore) ListIdentityProviderGroupTeams(ctx context.Context, orgID string) ([]business.IdentityProviderGroupTeam, error) {
	rows, err := s.getQueryExecutor(ctx).Query(ctx, `
		SELECT group_name, team_id::text FROM identity_provider_group_teams WHERE org_id = $1 ORDER BY group_name, team_id`, orgID)
	if err != nil {
		return nil, wool.Get(ctx).In("ListIdentityProviderGroupTeams").Wrapf(err, "failed to list the group mappings")
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (business.IdentityProviderGroupTeam, error) {
		var m business.IdentityProviderGroupTeam
		return m, row.Scan(&m.Group, &m.TeamID)
	})
}

// identityProviderGroupFeedAttempts bounds how often an application that lost
// a serialization race is run again from its start.
const identityProviderGroupFeedAttempts = 8

// WithIdentityProviderGroupFeed runs fn in the one SERIALIZABLE control-plane
// transaction an application of a person's groups is: the authority core's
// own write (AuthorityCoreStore.Write) joins it, so what fn reads before the
// core decides, what the core's directory writes, the epoch it moves and the
// audit record commit together or not at all. fn is database-only and is run
// again from its start when Postgres aborts the transaction on a
// serialization failure; inside a caller's SERIALIZABLE control-plane
// transaction it joins that one, and the retry is the caller's.
func (s *PostgresStore) WithIdentityProviderGroupFeed(ctx context.Context, fn func(context.Context) error) error {
	recordControlPlane(ctx)
	if s.joinsControlPlane(ctx, controlPlaneSerializableWrite) {
		return fn(ctx)
	}
	var err error
	for attempt := range identityProviderGroupFeedAttempts {
		err = s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable}, fn)
		if !serializationFailure(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 5 * time.Millisecond):
		}
	}
	return fmt.Errorf("%w: %w", authority.ErrConflict, err)
}

// IdentityProviderGroupBaseline is the run of the provider's counter
// organization orgID is at: zero until it was moved.
func (s *PostgresStore) IdentityProviderGroupBaseline(ctx context.Context, orgID string) (uint64, error) {
	var baseline int64
	err := s.getQueryExecutor(ctx).QueryRow(ctx, `
		SELECT COALESCE((SELECT baseline FROM public.authority_core_group_baselines WHERE organization_id = $1), 0)`, orgID).Scan(&baseline)
	if err != nil {
		return 0, wool.Get(ctx).In("IdentityProviderGroupBaseline").Wrapf(err, "failed to read the baseline")
	}
	return uint64(baseline), nil
}

// MoveIdentityProviderGroupBaseline makes baseline organization orgID's. The
// answers applied under an earlier baseline are kept and no longer read
// (AppliedIdentityProviderGroups reads by baseline), which is how they are
// forgotten: the first answer under the new baseline applies whatever its
// version.
func (s *PostgresStore) MoveIdentityProviderGroupBaseline(ctx context.Context, orgID string, baseline uint64) error {
	_, err := s.getQueryExecutor(ctx).Exec(ctx, `
		INSERT INTO public.authority_core_group_baselines (organization_id, baseline) VALUES ($1, $2)
		ON CONFLICT (organization_id) DO UPDATE SET baseline = EXCLUDED.baseline, moved_at = CURRENT_TIMESTAMP`, orgID, int64(baseline))
	if err != nil {
		return wool.Get(ctx).In("MoveIdentityProviderGroupBaseline").Wrapf(err, "failed to move the baseline")
	}
	return nil
}

// AppliedIdentityProviderGroups is the answer last applied to userID in orgID
// under the organization's current baseline: its version and the digest of
// the groups it named; zero and empty when none was.
func (s *PostgresStore) AppliedIdentityProviderGroups(ctx context.Context, orgID, userID string) (version uint64, digest string, err error) {
	var applied int64
	err = s.getQueryExecutor(ctx).QueryRow(ctx, `
		SELECT a.version, a.digest
		  FROM public.authority_core_group_answers a
		 WHERE a.organization_id = $1 AND a.person_id = $2
		   AND a.baseline = COALESCE((SELECT b.baseline FROM public.authority_core_group_baselines b WHERE b.organization_id = $1), 0)`, orgID, userID).Scan(&applied, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", wool.Get(ctx).In("AppliedIdentityProviderGroups").Wrapf(err, "failed to read the answer applied")
	}
	return uint64(applied), digest, nil
}

// RecordIdentityProviderGroupTeams is the directory write of one application:
// it makes userID's membership of orgID's group-fed teams the ones among
// teams, and records the answer applied under the organization's current
// baseline. teams is every team the person holds afterwards, as the core
// decided it; a team no group feeds is never written here, in or out, so a
// list that left one out removes nobody from it. Each row written fires the
// membership trigger, which moves the person's authorization revision in
// this transaction. A membership that already stands is not offered to the
// insert at all: the trigger fires before a conflict is detected, so an
// insert that conflicted would move the revision, and end what was issued,
// for a change that did not happen.
func (s *PostgresStore) RecordIdentityProviderGroupTeams(ctx context.Context, orgID, userID string, teams []string, version uint64, digest string) error {
	w := wool.Get(ctx).In("RecordIdentityProviderGroupTeams")
	if teams == nil {
		teams = []string{}
	}
	q := s.getQueryExecutor(ctx)
	if _, err := q.Exec(ctx, `
		DELETE FROM public.team_members tm
		 WHERE tm.org_id = $1 AND tm.user_id = $2
		   AND EXISTS (SELECT 1 FROM public.identity_provider_group_teams g WHERE g.org_id = $1 AND g.team_id = tm.team_id)
		   AND NOT (tm.team_id::text = ANY($3::text[]))`, orgID, userID, teams); err != nil {
		return w.Wrapf(err, "failed to leave the teams no verified group feeds")
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO public.team_members (team_id, org_id, user_id, role)
		SELECT DISTINCT g.team_id, g.org_id, o.user_id, 'member'
		  FROM public.identity_provider_group_teams g
		  JOIN public.organization_members o ON o.org_id = g.org_id AND o.user_id = $2
		 WHERE g.org_id = $1 AND g.team_id::text = ANY($3::text[])
		   AND NOT EXISTS (SELECT 1 FROM public.team_members tm WHERE tm.team_id = g.team_id AND tm.user_id = o.user_id)`, orgID, userID, teams); err != nil {
		return w.Wrapf(err, "failed to join the teams the verified groups feed")
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO public.authority_core_group_answers (organization_id, person_id, baseline, version, digest)
		VALUES ($1, $2, COALESCE((SELECT b.baseline FROM public.authority_core_group_baselines b WHERE b.organization_id = $1), 0), $3, $4)
		ON CONFLICT (organization_id, person_id) DO UPDATE
		   SET baseline = EXCLUDED.baseline, version = EXCLUDED.version, digest = EXCLUDED.digest, applied_at = CURRENT_TIMESTAMP`,
		orgID, userID, int64(version), digest); err != nil {
		return w.Wrapf(err, "failed to record the answer applied")
	}
	return nil
}
