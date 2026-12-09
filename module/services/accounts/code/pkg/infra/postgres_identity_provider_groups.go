package infra

// Teams fed by identity-provider groups (migration 84): which teams of an
// organization follow which group, and the one statement pair that makes a
// person's membership of those teams what their verified groups say. Every
// method runs on the caller's transaction.

import (
	"context"

	"github.com/codefly-dev/core/wool"
	"github.com/jackc/pgx/v5"

	"accounts/pkg/business"
)

var _ business.IdentityProviderGroupStore = (*PostgresStore)(nil)

// MapIdentityProviderGroup makes team follow group in organization orgID. The
// composite reference to teams refuses a team of another organization.
func (s *PostgresStore) MapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) error {
	tag, err := s.getQueryExecutor(ctx).Exec(ctx, `
		INSERT INTO identity_provider_group_teams (org_id, group_name, team_id)
		SELECT t.org_id, $2, t.id FROM teams t WHERE t.id = $3 AND t.org_id = $1
		ON CONFLICT (org_id, group_name, team_id) DO NOTHING`, orgID, group, teamID)
	if err != nil {
		return wool.Get(ctx).In("MapIdentityProviderGroup").Wrapf(err, "failed to map the group to the team")
	}
	if tag.RowsAffected() == 0 {
		// Either the mapping stands already or the team is not one of this
		// organization's: tell them apart, so a foreign team is never
		// answered as mapped.
		var own bool
		if err := s.getQueryExecutor(ctx).QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM teams WHERE id = $2 AND org_id = $1)`, orgID, teamID).Scan(&own); err != nil {
			return wool.Get(ctx).In("MapIdentityProviderGroup").Wrapf(err, "failed to read the team")
		}
		if !own {
			return business.ErrIdentityProviderGroupTeamNotInOrganization
		}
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

// ApplyIdentityProviderGroupTeams makes userID's membership of the teams of
// orgID that follow a group exactly the teams groups map to: it joins the
// mapped teams they are not in (as a member; an existing membership keeps its
// role) and leaves the group-fed teams none of their groups map to. Teams no
// group feeds are untouched. Each row written fires the membership trigger,
// which moves the person's authorization revision in this transaction. A
// membership that already stands is not offered to the insert at all: the
// trigger fires before a conflict is detected, so an insert that conflicted
// would move the revision, and end what was issued, for a change that did
// not happen.
func (s *PostgresStore) ApplyIdentityProviderGroupTeams(ctx context.Context, orgID, userID string, groups []string) (added, removed []string, err error) {
	w := wool.Get(ctx).In("ApplyIdentityProviderGroupTeams")
	if groups == nil {
		groups = []string{}
	}
	q := s.getQueryExecutor(ctx)
	rows, err := q.Query(ctx, `
		DELETE FROM team_members tm
		 WHERE tm.org_id = $1 AND tm.user_id = $2
		   AND EXISTS (SELECT 1 FROM identity_provider_group_teams g WHERE g.org_id = $1 AND g.team_id = tm.team_id)
		   AND NOT EXISTS (SELECT 1 FROM identity_provider_group_teams g WHERE g.org_id = $1 AND g.team_id = tm.team_id AND g.group_name = ANY($3::text[]))
		RETURNING tm.team_id::text`, orgID, userID, groups)
	if err != nil {
		return nil, nil, w.Wrapf(err, "failed to leave the teams no verified group feeds")
	}
	if removed, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, nil, w.Wrapf(err, "failed to leave the teams no verified group feeds")
	}
	rows, err = q.Query(ctx, `
		INSERT INTO team_members (team_id, org_id, user_id, role)
		SELECT DISTINCT g.team_id, g.org_id, o.user_id, 'member'
		  FROM identity_provider_group_teams g
		  JOIN organization_members o ON o.org_id = g.org_id AND o.user_id = $2
		 WHERE g.org_id = $1 AND g.group_name = ANY($3::text[])
		   AND NOT EXISTS (SELECT 1 FROM team_members tm WHERE tm.team_id = g.team_id AND tm.user_id = o.user_id)
		ON CONFLICT (team_id, user_id) DO NOTHING
		RETURNING team_id::text`, orgID, userID, groups)
	if err != nil {
		return nil, nil, w.Wrapf(err, "failed to join the teams the verified groups feed")
	}
	if added, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, nil, w.Wrapf(err, "failed to join the teams the verified groups feed")
	}
	return added, removed, nil
}
