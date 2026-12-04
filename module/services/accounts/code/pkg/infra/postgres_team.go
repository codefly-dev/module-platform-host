package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/core/wool"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *PostgresStore) CreateTeam(ctx context.Context, team *gen.Team) error {
	w := wool.Get(ctx).In("CreateTeam")
	executor := s.getQueryExecutor(ctx)

	// parent_team_id is NULL for a root team (FK forbids '').
	var parent any
	if team.ParentTeamId != "" {
		parent = team.ParentTeamId
	}
	_, err := executor.Exec(ctx, `
		INSERT INTO teams (id, org_id, name, description, parent_team_id, slug, path, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, CURRENT_TIMESTAMP)`,
		team.Id, team.OrgId, team.Name, team.Description, parent, team.Slug, team.Path,
	)
	if err != nil {
		return w.Wrapf(err, "failed to insert team")
	}
	return nil
}

// ListTeams returns the org's teams, narrowed to the ones memberID belongs to
// when it is set. The membership test rides in the same statement rather than
// filtering a fetched page, so a caller who may not see a team never learns of
// it from a shortened list.
func (s *PostgresStore) ListTeams(ctx context.Context, orgID string, memberID string) ([]*gen.Team, error) {
	w := wool.Get(ctx).In("ListTeams")
	executor := s.getQueryExecutor(ctx)

	var member any
	if memberID != "" {
		member = memberID
	}
	rows, err := executor.Query(ctx, `
		SELECT id, org_id, name, description, parent_team_id, slug, path, created_at
		FROM teams t
		WHERE t.org_id = $1
		  AND ($2::uuid IS NULL OR EXISTS (
		        SELECT 1 FROM team_members m
		        WHERE m.team_id = t.id AND m.user_id = $2::uuid))
		ORDER BY t.path`, orgID, member,
	)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list teams")
	}
	defer rows.Close()

	var teams []*gen.Team
	for rows.Next() {
		var t gen.Team
		var createdAt time.Time
		var desc, parent *string
		if err := rows.Scan(&t.Id, &t.OrgId, &t.Name, &desc, &parent, &t.Slug, &t.Path, &createdAt); err != nil {
			return nil, w.Wrapf(err, "failed to scan team")
		}
		if desc != nil {
			t.Description = *desc
		}
		if parent != nil {
			t.ParentTeamId = *parent
		}
		t.CreatedAt = timestamppb.New(createdAt)
		teams = append(teams, &t)
	}
	return teams, nil
}

// GetTeamPath returns (orgID, path) for a team — the parent lookup CreateTeam
// uses to derive a child's path. ("", "") with no error when not found.
func (s *PostgresStore) GetTeamPath(ctx context.Context, teamID string) (string, string, error) {
	w := wool.Get(ctx).In("GetTeamPath")
	executor := s.getQueryExecutor(ctx)

	var orgID, path string
	err := executor.QueryRow(ctx,
		`SELECT org_id, path FROM teams WHERE id = $1`, teamID,
	).Scan(&orgID, &path)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", nil
		}
		return "", "", w.Wrapf(err, "failed to get team path")
	}
	return orgID, path, nil
}

// AddTeamMember inserts or re-roles a membership. org_id is taken from the team
// row rather than from an argument, and the join to organization_members makes
// the parent membership a precondition of the write itself: an ineligible
// target writes no row instead of relying on an earlier check in some caller.
// The composite foreign keys behind it (migration 127) hold the same line for
// writers that never come through here at all.
func (s *PostgresStore) AddTeamMember(ctx context.Context, teamID string, userID string, role string) error {
	w := wool.Get(ctx).In("AddTeamMember")
	executor := s.getQueryExecutor(ctx)

	tag, err := executor.Exec(ctx, `
		INSERT INTO team_members (team_id, org_id, user_id, role)
		SELECT t.id, t.org_id, o.user_id, $3::text
		FROM teams t
		JOIN organization_members o
		  ON o.org_id = t.org_id AND o.user_id = $2
		WHERE t.id = $1
		ON CONFLICT (team_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
		teamID, userID, role,
	)
	if err != nil {
		// A parent membership retired between this statement's snapshot and its
		// referential check reports the same ineligibility, not an internal fault.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "team_members_parent_org_membership_fkey" {
			return business.ErrTeamMemberNotInParentOrganization
		}
		return w.Wrapf(err, "failed to add team member")
	}
	if tag.RowsAffected() == 0 {
		return business.ErrTeamMemberNotInParentOrganization
	}
	return nil
}

func (s *PostgresStore) RemoveTeamMember(ctx context.Context, teamID string, userID string) error {
	w := wool.Get(ctx).In("RemoveTeamMember")
	executor := s.getQueryExecutor(ctx)

	_, err := executor.Exec(ctx, `
		DELETE FROM team_members WHERE team_id = $1 AND user_id = $2`,
		teamID, userID,
	)
	if err != nil {
		return w.Wrapf(err, "failed to remove team member")
	}
	return nil
}

// RemoveOrgTeamMemberships deletes every team membership one user holds in one
// organization as a single statement, on the caller's transaction, and reports
// how many rows went. The JOIN to teams is what scopes the delete to the
// organization, and it is also what team_members' RLS policy checks, so the
// statement is confined to the tenant the surrounding WithOrgTx opened.
//
// Row-level rather than statement-level: migration 78's
// team_members_bump_authorization_revision fires FOR EACH ROW, so every removed
// membership still bumps the user's authorization revision and invalidates
// their sessions.
func (s *PostgresStore) RemoveOrgTeamMemberships(ctx context.Context, orgID string, userID string) (int64, error) {
	w := wool.Get(ctx).In("RemoveOrgTeamMemberships")

	tag, err := s.getQueryExecutor(ctx).Exec(ctx, `
		DELETE FROM team_members tm
		USING teams t
		WHERE tm.team_id = t.id
		  AND t.org_id = $1
		  AND tm.user_id = $2`,
		orgID, userID,
	)
	if err != nil {
		return 0, w.Wrapf(err, "failed to remove org team memberships")
	}
	return tag.RowsAffected(), nil
}

// EndMemberAuthority is business.Store's: one statement, so what it counts is
// what it ended. A module installation's role grants are keyed by the
// installation's id, a solution installation's by the core's own.
func (s *PostgresStore) EndMemberAuthority(ctx context.Context, orgID string, userID string) ([]string, error) {
	w := wool.Get(ctx).In("EndMemberAuthority")
	var assignments, scopeGrants, shares, keys, roles, delegations int64
	err := s.getQueryExecutor(ctx).QueryRow(ctx, `
		WITH assignments AS (
			DELETE FROM role_assignments
			 WHERE org_id = $1 AND subject_kind = 'principal' AND subject_id = $2 RETURNING 1),
		scope_grants_ended AS (
			DELETE FROM scope_grants
			 WHERE org_id = $1 AND subject_kind = 'principal' AND subject_id = $2 RETURNING 1),
		shares AS (
			DELETE FROM record_shares
			 WHERE org_id = $1 AND subject_kind = 'principal' AND subject_id = $2 RETURNING 1),
		keys AS (
			UPDATE api_keys SET revoked_at = NOW()
			 WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING 1),
		roles AS (
			DELETE FROM authority_core_role_grants
			 WHERE person_id = $2::text
			   AND installation_id IN (
			       SELECT id FROM authority_core_installations WHERE organization_id = $1
			       UNION SELECT id::text FROM installations WHERE org_id = $1) RETURNING 1),
		delegations AS (
			UPDATE authority_core_delegations SET revoked = true
			 WHERE organization_id = $1 AND grantor = $2::text AND NOT revoked RETURNING 1)
		SELECT (SELECT count(*) FROM assignments), (SELECT count(*) FROM scope_grants_ended),
		       (SELECT count(*) FROM shares), (SELECT count(*) FROM keys),
		       (SELECT count(*) FROM roles), (SELECT count(*) FROM delegations)`,
		orgID, userID,
	).Scan(&assignments, &scopeGrants, &shares, &keys, &roles, &delegations)
	if err != nil {
		return nil, w.Wrapf(err, "failed to end the member's grants")
	}
	var ended []string
	for _, kind := range []struct {
		name  string
		count int64
	}{{"api_keys", keys}, {"delegations", delegations}, {"record_shares", shares}, {"role_assignments", assignments},
		{"role_grants", roles}, {"scope_grants", scopeGrants}} {
		if kind.count > 0 {
			ended = append(ended, fmt.Sprintf("%s:%d", kind.name, kind.count))
		}
	}
	return ended, nil
}

func (s *PostgresStore) GetTeamMembership(ctx context.Context, orgID string, teamID string, userID string) (*gen.TeamMembership, error) {
	w := wool.Get(ctx).In("GetTeamMembership")
	var membership *gen.TeamMembership
	load := func(ctx context.Context, executor ReadQueryExecutor, query string, args ...any) error {
		var value gen.TeamMembership
		var role string
		var joinedAt time.Time
		err := executor.QueryRow(ctx, query, args...).Scan(&value.TeamId, &value.UserId, &role, &joinedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return w.Wrapf(err, "failed to get team membership")
		}
		value.Role = parseTeamRole(role)
		value.JoinedAt = timestamppb.New(joinedAt)
		membership = &value
		return nil
	}

	err := s.readAs(ctx, orgID, userID, func(ctx context.Context, executor ReadQueryExecutor) error {
		return load(ctx, executor, `
			SELECT team_id, user_id, role, joined_at
			FROM team_members
			WHERE team_id = $1
			  AND user_id = current_setting('`+UserScopeSetting+`', true)::uuid`, teamID)
	})
	return membership, err
}

// UpdateTeam renames / re-describes a team and returns the updated row. RLS
// (teams_update) is satisfied by the org-scoped tx the business layer opens.
func (s *PostgresStore) UpdateTeam(ctx context.Context, teamID, name, description string) (*gen.Team, error) {
	w := wool.Get(ctx).In("UpdateTeam")
	executor := s.getQueryExecutor(ctx)

	var t gen.Team
	var createdAt time.Time
	var desc, parent *string
	err := executor.QueryRow(ctx, `
		UPDATE teams SET name = $2, description = $3
		WHERE id = $1
		RETURNING id, org_id, name, description, parent_team_id, slug, path, created_at`,
		teamID, name, description,
	).Scan(&t.Id, &t.OrgId, &t.Name, &desc, &parent, &t.Slug, &t.Path, &createdAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, w.NewError("team not found")
		}
		return nil, w.Wrapf(err, "failed to update team")
	}
	if desc != nil {
		t.Description = *desc
	}
	if parent != nil {
		t.ParentTeamId = *parent
	}
	t.CreatedAt = timestamppb.New(createdAt)
	return &t, nil
}

// DeleteTeam removes a team and its memberships. Memberships go first (no reliance
// on a DB cascade); both run in the org-scoped tx the business layer opens.
func (s *PostgresStore) DeleteTeam(ctx context.Context, teamID string) error {
	w := wool.Get(ctx).In("DeleteTeam")
	executor := s.getQueryExecutor(ctx)

	if _, err := executor.Exec(ctx, `DELETE FROM team_members WHERE team_id = $1`, teamID); err != nil {
		return w.Wrapf(err, "failed to remove team members")
	}
	if _, err := executor.Exec(ctx, `DELETE FROM teams WHERE id = $1`, teamID); err != nil {
		return w.Wrapf(err, "failed to delete team")
	}
	return nil
}

func (s *PostgresStore) ListTeamMembers(ctx context.Context, teamID string) ([]*gen.TeamMembership, error) {
	w := wool.Get(ctx).In("ListTeamMembers")
	executor := s.getQueryExecutor(ctx)

	rows, err := executor.Query(ctx, `
		SELECT team_id, user_id, role, joined_at,
		       COALESCE(public.organization_member_primary_email(user_id), '')
		FROM team_members WHERE team_id = $1
		ORDER BY joined_at`, teamID,
	)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list team members")
	}
	defer rows.Close()

	var members []*gen.TeamMembership
	for rows.Next() {
		var m gen.TeamMembership
		var role string
		var joinedAt time.Time
		if err := rows.Scan(&m.TeamId, &m.UserId, &role, &joinedAt, &m.UserEmail); err != nil {
			return nil, w.Wrapf(err, "failed to scan team member")
		}
		m.Role = parseTeamRole(role)
		m.JoinedAt = timestamppb.New(joinedAt)
		members = append(members, &m)
	}
	return members, nil
}

// GetTeamOrgID looks up the org owning teamID. Returns "" with no
// error when the team isn't found (or RLS hides it from this
// caller — callers should wrap in WithControlPlane when they need the
// lookup to succeed regardless of current tenant context).
func (s *PostgresStore) GetTeamOrgID(ctx context.Context, teamID string) (string, error) {
	w := wool.Get(ctx).In("GetTeamOrgID")
	executor := s.getQueryExecutor(ctx)

	var orgID string
	err := executor.QueryRow(ctx,
		`SELECT org_id FROM teams WHERE id = $1`, teamID,
	).Scan(&orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return "", w.Wrapf(err, "failed to get team org")
	}
	return orgID, nil
}

func parseTeamRole(role string) gen.TeamRole {
	switch role {
	case "owner":
		return gen.TeamRole_TEAM_ROLE_OWNER
	case "admin":
		return gen.TeamRole_TEAM_ROLE_ADMIN
	case "member":
		return gen.TeamRole_TEAM_ROLE_MEMBER
	default:
		return gen.TeamRole_TEAM_ROLE_UNSPECIFIED
	}
}

// ListVisibleSubjects projects the org's team tree onto one viewer: the OTHER
// users who belong to a team at or below a team the viewer belongs to. A viewer
// in no team sees nobody, which is the fail-closed answer.
//
// The viewer is excluded: seeing one's own rows is ownership, not a grant from
// the hierarchy. Including it would also make the set's size depend on whether
// the viewer happens to be in a team at all, since an unplaced viewer's set is
// empty either way.
//
// Subtree membership is read off the materialized path rather than walked
// through parent_team_id: teams.path is derived at creation and a team is never
// re-parented, so a prefix match is the tree. Slugs are [a-z0-9-] by CHECK
// constraint, so a path can carry no LIKE metacharacter.
//
// The caller reads the whole set in one statement and passes limit as its cap
// plus one, so a set past the cap is detectable rather than silently truncated.
// No ORDER BY: the result is a set, and leaving it unordered lets the planner
// satisfy DISTINCT by hash aggregate instead of a sort. RLS on teams and
// team_members is org-GUC'd, so this runs inside the caller's WithOrgTx.
func (s *PostgresStore) ListVisibleSubjects(ctx context.Context, orgID, viewerID string, limit int) ([]string, error) {
	w := wool.Get(ctx).In("ListVisibleSubjects")
	executor := s.getQueryExecutor(ctx)

	rows, err := executor.Query(ctx, `
		SELECT DISTINCT visible_member.user_id
		FROM team_members viewer_member
		JOIN teams viewer_team ON viewer_team.id = viewer_member.team_id
		JOIN teams visible_team
		  ON visible_team.org_id = viewer_team.org_id
		 AND (visible_team.id = viewer_team.id OR visible_team.path LIKE viewer_team.path || '/%')
		JOIN team_members visible_member ON visible_member.team_id = visible_team.id
		WHERE viewer_member.user_id = $1
		  AND viewer_team.org_id = $2
		  AND visible_member.user_id <> $1
		LIMIT $3`, viewerID, orgID, limit,
	)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list visible subjects")
	}
	defer rows.Close()

	var subjects []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, w.Wrapf(err, "failed to scan visible subject")
		}
		subjects = append(subjects, id)
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "failed iterating visible subjects")
	}
	return subjects, nil
}
