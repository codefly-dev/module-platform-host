package infra

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra/storetx"

	"github.com/codefly-dev/core/wool"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *PostgresStore) CreateRole(ctx context.Context, role *gen.Role) error {
	w := wool.Get(ctx).In("CreateRole")

	// Reuse the caller's tx if one is on context — that's where
	// WithOrgTx / WithControlPlane put it, and stacking a fresh BeginTxFunc
	// would lose the SET LOCAL codefly.current_tenant_id state and the role
	// INSERT would fail the WITH CHECK on the polymorphic policy
	// (Phase 2E migration). Same pattern as postgres_org.go's
	// CreateOrganization.
	exec := func(ctx context.Context) error {
		executor := s.getQueryExecutor(ctx)
		var orgID *string
		if role.OrgId != "" {
			orgID = &role.OrgId
		}
		// derived_from is named and written NULL rather than left to its default:
		// this is the tenant's own role-creation path, and a role THIS HOST
		// derived (derived_module_access.go) may never be minted through it. A
		// derived role is invisible in every picker and refuses every hand
		// grant, so one created here would be a role an administrator could see
		// and then not use; naming the column is what keeps a later editor from
		// quietly carrying provenance in on a copied statement.
		if _, err := executor.Exec(ctx, `
			INSERT INTO roles (id, name, description, built_in, org_id, derived_from, created_at)
			VALUES ($1, $2, $3, $4, $5, NULL, CURRENT_TIMESTAMP)`,
			role.Id, role.Name, role.Description, role.BuiltIn, orgID,
		); err != nil {
			return w.Wrapf(err, "failed to insert role")
		}
		for _, perm := range role.Permissions {
			if _, err := executor.Exec(ctx, `
				INSERT INTO role_permissions (role_id, resource, action)
				VALUES ($1, $2, $3)
				ON CONFLICT DO NOTHING`,
				role.Id, perm.Resource, perm.Action,
			); err != nil {
				return w.Wrapf(err, "failed to insert permission")
			}
		}
		return nil
	}

	if storetx.Tx(ctx) != nil {
		return exec(ctx)
	}
	return ErrNoStoreTransaction
}

func (s *PostgresStore) ListRoles(ctx context.Context, orgID string) ([]*gen.Role, error) {
	w := wool.Get(ctx).In("ListRoles")
	executor := s.getQueryExecutor(ctx)

	// Single LEFT JOIN query replaces the N+1 "one SELECT per role" pattern
	// that was flagged in the audit. We group by role_id on the client side
	// since pg's array_agg would require aligning Permission's two columns
	// into a single aggregated type and the client-side fold is simpler.
	var rows pgx.Rows
	var err error
	const baseQuery = `
		SELECT r.id, r.name, r.description, r.built_in, r.org_id, r.created_at,
		       rp.resource, rp.action
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.role_id = r.id
		`
	// A DERIVED role is never listed. This listing is what every role picker
	// reads — the grant dialog's among them — and a derived role offered there
	// could be granted to a team by hand at any node, which would give that
	// team the module reach of a solution it holds no installation grant on.
	// The grant paths refuse it too (GrantScope, AssignRole, ShareRecord); this
	// is the half that keeps it from being offered in the first place, because a
	// control an administrator can see and not use is its own defect.
	if orgID == "" {
		rows, err = executor.Query(ctx, baseQuery+`
			WHERE r.derived_from IS NULL AND r.org_id IS NULL
			ORDER BY r.built_in DESC, r.name, rp.resource, rp.action`,
		)
	} else {
		rows, err = executor.Query(ctx, baseQuery+`
			WHERE r.derived_from IS NULL AND (r.org_id IS NULL OR r.org_id = $1)
			ORDER BY r.built_in DESC, r.name, rp.resource, rp.action`, orgID,
		)
	}
	if err != nil {
		return nil, w.Wrapf(err, "failed to list roles")
	}
	defer rows.Close()

	// Fold rows by role id; LEFT JOIN means a role with no perms returns
	// exactly one row with NULL resource/action.
	byID := make(map[string]*gen.Role)
	var order []string
	for rows.Next() {
		var (
			rid, rname string
			builtIn    bool
			// description is NULLABLE, and the role catalog writes NULL for a
			// role it declares without one (nilIfEmpty, postgres_role_catalog.go).
			// Scanning it into a string made this listing — the picker every
			// grant dialog reads — fail outright for the whole organisation after
			// such an import, with "cannot scan NULL into *string". Fixed here,
			// where the column's nullability is read, rather than by requiring
			// every writer to store an empty string.
			rdesc            *string
			orgIDVal         *string
			createdAt        time.Time
			resource, action *string
		)
		if err := rows.Scan(&rid, &rname, &rdesc, &builtIn, &orgIDVal, &createdAt, &resource, &action); err != nil {
			return nil, w.Wrapf(err, "failed to scan role row")
		}
		r, seen := byID[rid]
		if !seen {
			r = &gen.Role{Id: rid, Name: rname, BuiltIn: builtIn}
			if rdesc != nil {
				r.Description = *rdesc
			}
			if orgIDVal != nil {
				r.OrgId = *orgIDVal
			}
			byID[rid] = r
			order = append(order, rid)
		}
		if resource != nil && action != nil {
			r.Permissions = append(r.Permissions, &gen.Permission{Resource: *resource, Action: *action})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "failed iterating role rows")
	}

	roles := make([]*gen.Role, 0, len(order))
	for _, id := range order {
		roles = append(roles, byID[id])
	}
	return roles, nil
}

// UpdateRole replaces a custom role's description and permission set. orgID
// names the scope the caller was authorized for, and it is part of the row
// lookup rather than a check beside it: a role in another scope reads as
// not found, so an org admin cannot reach a global role or another tenant's
// by passing its id. Built-in roles are refused for the same reason
// DeleteRole refuses them — they are the platform's standard vocabulary.
func (s *PostgresStore) UpdateRole(ctx context.Context, roleID, orgID, description string, permissions []*gen.Permission) (*gen.Role, error) {
	w := wool.Get(ctx).In("UpdateRole")
	executor := s.getQueryExecutor(ctx)

	var scope any
	if orgID != "" {
		scope = orgID
	}

	var (
		name        string
		builtIn     bool
		derivedFrom *string
	)
	// FOR UPDATE states the serialization this replace depends on rather than
	// inheriting it. Two concurrent saves must not interleave: under READ
	// COMMITTED a second editor whose DELETE runs before the first commits
	// cannot see the rows the first inserted, so each removes what it read and
	// adds its own set and the role ends up holding the UNION of two sets
	// neither administrator asked for. Today the unconditional `UPDATE roles
	// SET description` below already takes the row lock that prevents it, so
	// the lock here is not what makes it correct — it is what keeps it correct
	// if that write ever becomes conditional on the description having changed.
	err := executor.QueryRow(ctx, `
		SELECT name, built_in, derived_from FROM roles
		WHERE id = $1 AND org_id IS NOT DISTINCT FROM $2::uuid
		FOR UPDATE`,
		roleID, scope,
	).Scan(&name, &builtIn, &derivedFrom)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Errorf(codes.NotFound, "role %q not found", roleID)
		}
		return nil, w.Wrapf(err, "failed to read role")
	}
	if builtIn {
		return nil, status.Error(codes.FailedPrecondition, "cannot update built-in role")
	}
	// A derived role's permissions are a function of the solution's declared
	// consumption and the role the administrator chose, re-derived on the next
	// grant or revoke of its cause. An edit here would be silently reverted at
	// best, and at worst would widen a live carried grant beyond what the
	// solution declared — which is the one thing the derivation guarantees.
	if derivedFrom != nil {
		return nil, status.Errorf(codes.FailedPrecondition,
			"role %q is derived by this host from %s: its permissions are the solution's declared "+
				"consumption intersected with the chosen role, and editing them would widen a carried grant",
			roleID, *derivedFrom)
	}

	if _, err := executor.Exec(ctx, `
		UPDATE roles SET description = $2 WHERE id = $1`, roleID, description,
	); err != nil {
		return nil, w.Wrapf(err, "failed to update role")
	}
	if _, err := executor.Exec(ctx, `
		DELETE FROM role_permissions WHERE role_id = $1`, roleID,
	); err != nil {
		return nil, w.Wrapf(err, "failed to clear role permissions")
	}
	for _, perm := range permissions {
		if _, err := executor.Exec(ctx, `
			INSERT INTO role_permissions (role_id, resource, action)
			VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`,
			roleID, perm.Resource, perm.Action,
		); err != nil {
			return nil, w.Wrapf(err, "failed to insert permission")
		}
	}

	// Read the grants back rather than echoing the request: ON CONFLICT DO
	// NOTHING collapses a duplicate the caller sent, so the argument is the
	// set that was asked for, not the set the role now holds.
	rows, err := executor.Query(ctx, `
		SELECT resource, action FROM role_permissions
		WHERE role_id = $1 ORDER BY resource, action`, roleID,
	)
	if err != nil {
		return nil, w.Wrapf(err, "failed to read back role permissions")
	}
	defer rows.Close()
	stored := make([]*gen.Permission, 0, len(permissions))
	for rows.Next() {
		var resource, action string
		if err := rows.Scan(&resource, &action); err != nil {
			return nil, w.Wrapf(err, "failed to scan role permission")
		}
		stored = append(stored, &gen.Permission{Resource: resource, Action: action})
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "failed iterating role permissions")
	}

	return &gen.Role{
		Id:          roleID,
		Name:        name,
		Description: description,
		Permissions: stored,
		OrgId:       orgID,
	}, nil
}

func (s *PostgresStore) DeleteRole(ctx context.Context, roleID string) error {
	w := wool.Get(ctx).In("DeleteRole")
	executor := s.getQueryExecutor(ctx)

	// Prevent deleting built-in roles
	var builtIn bool
	var derivedFrom *string
	err := executor.QueryRow(ctx, `SELECT built_in, derived_from FROM roles WHERE id = $1`, roleID).Scan(&builtIn, &derivedFrom)
	if err != nil {
		return w.Wrapf(err, "failed to check role")
	}
	if builtIn {
		return w.NewError("cannot delete built-in role")
	}
	// Deleting a derived role cascades away every carried grant that holds it,
	// so a solution's teams would silently lose the module access the solution
	// declares it needs, with no revocation of the cause to explain it. The
	// derived set is this host's to manage: it goes when its cause goes.
	if derivedFrom != nil {
		return status.Errorf(codes.FailedPrecondition,
			"role %q is derived by this host from %s and is removed with the grant that caused it, "+
				"never on its own: deleting it would cascade away the carried grants that hold it",
			roleID, *derivedFrom)
	}

	_, err = executor.Exec(ctx, `DELETE FROM roles WHERE id = $1`, roleID)
	if err != nil {
		return w.Wrapf(err, "failed to delete role")
	}
	return nil
}

func (s *PostgresStore) AssignRole(ctx context.Context, assignment *gen.RoleAssignment) error {
	w := wool.Get(ctx).In("AssignRole")
	executor := s.getQueryExecutor(ctx)

	var subjectKind string
	switch assignment.SubjectKind {
	case gen.SubjectKind_SUBJECT_KIND_PRINCIPAL:
		subjectKind = "principal"
	case gen.SubjectKind_SUBJECT_KIND_TEAM:
		subjectKind = "team"
	default:
		return fmt.Errorf("assign role: unsupported subject kind %s", assignment.SubjectKind)
	}

	// Bind the assignment to a role the caller's tenant can actually see. The
	// roles FK bypasses RLS, so without this an org admin (authorized for their
	// own org by the handler) could assign another org's role_id; under WithOrgTx
	// the roles policy exposes only own-org and global roles, matching GrantScope
	// and ShareRecord.
	if err := requireVisibleRole(ctx, executor, assignment.RoleId); err != nil {
		return w.Wrapf(err, "failed to validate role")
	}

	// A role assignment is ORGANISATION-WIDE or scoped by a free-text `scope`,
	// and it is resolved by CheckPermission rather than by the scope tree. An
	// assignment of a DERIVED role would therefore hand every member of the
	// organisation — or of the named scope — the module reach a solution
	// declared, with no installation, no exposure grant and no cause to revoke
	// it with. That is strictly worse than the node path it bypasses, so it is
	// refused here exactly as hard: a derived role is granted only by the
	// derivation, at one node, with its cause named.
	if err := requireNotDerivedRole(ctx, executor, assignment.RoleId); err != nil {
		return w.Wrapf(err, "failed to validate role")
	}

	// Handle nullable org_id and scope
	var orgID, scope interface{}
	if assignment.OrgId != "" {
		orgID = assignment.OrgId
	}
	if assignment.Scope != "" {
		scope = assignment.Scope
	}

	_, err := executor.Exec(ctx, `
		INSERT INTO role_assignments (id, subject_id, subject_kind, role_id, org_id, scope, assigned_at)
		VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
		ON CONFLICT DO NOTHING`,
		assignment.Id, assignment.SubjectId, subjectKind,
		assignment.RoleId, orgID, scope,
	)
	if err != nil {
		return w.Wrapf(err, "failed to assign role")
	}
	return nil
}

// ListRoleAssignments returns assignments scoped to an org, optionally
// filtered by subject. Inside WithOrgTx the role_assignments policy
// (Phase 2E) filters to org_id = current setting; the subject_id +
// kind filters narrow further on top of that.
func (s *PostgresStore) ListRoleAssignments(ctx context.Context, orgID string, subjectID string, subjectKind gen.SubjectKind) ([]*gen.RoleAssignment, error) {
	w := wool.Get(ctx).In("ListRoleAssignments")
	executor := s.getQueryExecutor(ctx)

	query := `
		SELECT id, subject_id, subject_kind, role_id, org_id, scope, assigned_at
		FROM role_assignments
		WHERE 1=1`
	args := []any{}
	argN := 1
	if orgID != "" {
		query += fmt.Sprintf(" AND org_id = $%d", argN)
		args = append(args, orgID)
		argN++
	}
	if subjectID != "" {
		query += fmt.Sprintf(" AND subject_id = $%d", argN)
		args = append(args, subjectID)
		argN++
	}
	switch subjectKind {
	case gen.SubjectKind_SUBJECT_KIND_UNSPECIFIED:
		// No kind filter: return both direct Principal and Team assignments.
	case gen.SubjectKind_SUBJECT_KIND_PRINCIPAL:
		query += fmt.Sprintf(" AND subject_kind = $%d", argN)
		args = append(args, "principal")
	case gen.SubjectKind_SUBJECT_KIND_TEAM:
		query += fmt.Sprintf(" AND subject_kind = $%d", argN)
		args = append(args, "team")
	default:
		return nil, fmt.Errorf("list role assignments: unsupported subject kind %s", subjectKind)
	}
	query += " ORDER BY assigned_at DESC"

	rows, err := executor.Query(ctx, query, args...)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list role assignments")
	}
	defer rows.Close()

	var out []*gen.RoleAssignment
	for rows.Next() {
		var (
			id, subjID, kind, roleID string
			orgIDVal, scopeVal       *string
			assignedAt               time.Time
		)
		if err := rows.Scan(&id, &subjID, &kind, &roleID, &orgIDVal, &scopeVal, &assignedAt); err != nil {
			return nil, w.Wrapf(err, "failed to scan assignment row")
		}
		ra := &gen.RoleAssignment{
			Id:         id,
			SubjectId:  subjID,
			RoleId:     roleID,
			AssignedAt: timestamppb.New(assignedAt),
		}
		switch kind {
		case "principal":
			ra.SubjectKind = gen.SubjectKind_SUBJECT_KIND_PRINCIPAL
		case "team":
			ra.SubjectKind = gen.SubjectKind_SUBJECT_KIND_TEAM
		default:
			return nil, fmt.Errorf("list role assignments: unsupported stored subject kind %q", kind)
		}
		if orgIDVal != nil {
			ra.OrgId = *orgIDVal
		}
		if scopeVal != nil {
			ra.Scope = *scopeVal
		}
		out = append(out, ra)
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "iterating assignment rows")
	}
	return out, nil
}

func (s *PostgresStore) RevokeRole(ctx context.Context, subjectID string, roleID string, orgID string, scope string) error {
	w := wool.Get(ctx).In("RevokeRole")
	executor := s.getQueryExecutor(ctx)

	// PostgreSQL comparisons against NULL yield NULL (unknown), not false —
	// so `org_id = '' OR ...` silently misses NULL org_id rows. Pass NULL
	// explicitly via sql.NullString when the caller passed an empty string
	// so the `IS NOT DISTINCT FROM` semantic works in a single expression.
	var orgArg, scopeArg any
	if orgID == "" {
		orgArg = nil
	} else {
		orgArg = orgID
	}
	if scope == "" {
		scopeArg = nil
	} else {
		scopeArg = scope
	}

	// IS NOT DISTINCT FROM treats NULL = NULL as true; works with both
	// NULL rows and concrete values, and keeps the query parameterized.
	tag, err := executor.Exec(ctx, `
		DELETE FROM role_assignments
		WHERE subject_id = $1 AND role_id = $2
		  AND org_id IS NOT DISTINCT FROM $3
		  AND scope IS NOT DISTINCT FROM $4`,
		subjectID, roleID, orgArg, scopeArg,
	)
	if err != nil {
		return w.Wrapf(err, "failed to revoke role")
	}
	// Every column of the predicate is part of the assignment's identity, so a
	// caller that omits the scope of a scope-qualified grant matches nothing.
	// Reporting that as success tells an administrator authority was removed
	// when it is still held, which is the one answer this must never give.
	if tag.RowsAffected() == 0 {
		return status.Errorf(codes.NotFound, "no role assignment for subject %q and role %q in this scope", subjectID, roleID)
	}
	return nil
}

// assignmentSubjectPredicate is the one definition of "which role_assignments
// rows belong to this subject": a principal's own rows plus the rows of every
// team it belongs to, or a team's own rows. Both the decision and the scope
// survey below read it, so the survey can never report a scope the decision
// would not have honoured.
func assignmentSubjectPredicate(subjectKind gen.SubjectKind) (string, error) {
	switch subjectKind {
	case gen.SubjectKind_SUBJECT_KIND_PRINCIPAL:
		return `(
			(ra.subject_kind = 'principal' AND ra.subject_id = $1)
			OR
			(ra.subject_kind = 'team' AND ra.subject_id IN (
				SELECT team_id FROM team_members WHERE user_id = $1
			))
		)`, nil
	case gen.SubjectKind_SUBJECT_KIND_TEAM:
		return `(ra.subject_kind = 'team' AND ra.subject_id = $1)`, nil
	default:
		return "", fmt.Errorf("unsupported subject kind %s", subjectKind)
	}
}

// ScopesGrantingPermission lists the assignment scopes at which a subject holds
// (resource, action) in one organization, for the administrative explanation of
// a decision.
//
// It exists because CheckPermission's scope rule is strict in a way no caller
// can see in its answer: an unscoped question is satisfied only by a NULL-scope
// assignment, so a subject entitled solely at scope "project-7" is reported
// exactly like a subject with no entitlement at all. Both return
// "no matching permission found". Reporting the scopes alongside the decision is
// what keeps an administrator from reading that denial as "this subject cannot
// do this".
//
// Only scoped rows are listed: a NULL-scope assignment is organization-wide and
// already answers every question, scoped or not, through the decision itself.
func (s *PostgresStore) ScopesGrantingPermission(ctx context.Context, subjectID string, subjectKind gen.SubjectKind, resource string, action string, orgID string) ([]string, error) {
	w := wool.Get(ctx).In("ScopesGrantingPermission")
	subjectPredicate, err := assignmentSubjectPredicate(subjectKind)
	if err != nil {
		return nil, fmt.Errorf("scopes granting permission: %w", err)
	}

	query := `
		SELECT DISTINCT ra.scope
		FROM role_assignments ra
		JOIN roles r ON ra.role_id = r.id
		JOIN role_permissions rp ON r.id = rp.role_id
		WHERE ` + subjectPredicate + `
		AND (rp.resource = '*' OR rp.resource = $2)
		AND (rp.action = '*' OR rp.action = $3)
		AND ra.scope IS NOT NULL
		AND (ra.org_id IS NULL OR ra.org_id = $4)
		ORDER BY ra.scope`

	rows, err := s.getQueryExecutor(ctx).Query(ctx, query, subjectID, resource, action, orgID)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list scopes granting permission")
	}
	defer rows.Close()

	var scopes []string
	for rows.Next() {
		var scope string
		if err := rows.Scan(&scope); err != nil {
			return nil, w.Wrapf(err, "failed to scan granting scope")
		}
		scopes = append(scopes, scope)
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "failed to read granting scopes")
	}
	return scopes, nil
}

// CheckPermission checks whether a subject (direct principal or team) has a
// given permission.
// It supports:
//   - Wildcard permissions: resource="*" or action="*" match everything
//   - Scope matching (strict): an unscoped check (scope=="") is satisfied only
//     by NULL-scope assignments; a scoped check is satisfied by an assignment
//     with the same scope OR a NULL-scope assignment. NULL-scope assignments
//     are deliberately org-wide and subsume all scopes — a scoped grant never
//     widens to satisfy an unscoped check.
//   - Team inheritance: human principals also inherit permissions assigned to
//     teams they belong to
func (s *PostgresStore) CheckPermission(ctx context.Context, subjectID string, subjectKind gen.SubjectKind, resource string, action string, orgID string, scope string) (bool, string, error) {
	w := wool.Get(ctx).In("CheckPermission")
	executor := s.getQueryExecutor(ctx)

	// Query: find any role assignment for this subject (or their teams) that grants
	// the requested resource:action permission via wildcard matching.
	//
	// This single query handles:
	// 1. Direct principal role assignments
	// 2. Team role assignments (for human principals who are team members)
	// 3. Wildcard permission matching (* on resource or action)
	// 4. Scope matching (strict): unscoped checks match only NULL-scope
	//    assignments; scoped checks match the same scope or a NULL (org-wide) scope
	// 5. Org scoping (NULL org = global role, specific org = org role)
	// Build query dynamically to avoid passing empty strings as UUID parameters
	subjectPredicate, err := assignmentSubjectPredicate(subjectKind)
	if err != nil {
		return false, "", fmt.Errorf("check permission: %w", err)
	}

	query := `
		SELECT rp.resource, rp.action, r.name as role_name
		FROM role_assignments ra
		JOIN roles r ON ra.role_id = r.id
		JOIN role_permissions rp ON r.id = rp.role_id
		WHERE ` + subjectPredicate + `
		AND (rp.resource = '*' OR rp.resource = $2)
		AND (rp.action = '*' OR rp.action = $3)`

	args := []any{subjectID, resource, action}

	if orgID != "" {
		query += ` AND (ra.org_id IS NULL OR ra.org_id = $4)`
		args = append(args, orgID)
	} else {
		query += ` AND ra.org_id IS NULL`
	}

	if scope != "" {
		query += fmt.Sprintf(` AND (ra.scope IS NULL OR ra.scope = $%d)`, len(args)+1)
		args = append(args, scope)
	} else {
		query += ` AND ra.scope IS NULL`
	}

	query += ` LIMIT 1`

	var matchedResource, matchedAction, roleName string
	err = executor.QueryRow(ctx, query, args...).Scan(&matchedResource, &matchedAction, &roleName)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, "no matching permission found", nil
		}
		return false, "", w.Wrapf(err, "failed to check permission")
	}

	return true, "granted via role: " + roleName, nil
}

// ResolveIdentity maps an auth provider ID to internal user/org/roles.
// Used by the auth sidecar to translate external auth IDs into internal identifiers.
// Returns org_role (from organization_members) and platform_role (from platform_admins).
func (s *PostgresStore) ResolveIdentity(ctx context.Context, provider string, providerID string) (*business.ResolvedIdentity, error) {
	w := wool.Get(ctx).In("ResolveIdentity")

	// Auth-flow read: organization_members + role_assignments are
	// RLS-protected and we don't yet have a tenant on context (the
	// whole point of resolving is to FIND the tenant). Open a tx and
	// assume app_control_plane so the SELECTs see all tenants. The defer handles release;
	// queries are read-only so commit-vs-rollback semantics don't
	// matter for data correctness.
	//
	// Role membership is the explicit capability: app_tenant cannot mint it by
	// setting a custom session variable, and only the control-plane pool's login
	// holds it.
	var resolved *business.ResolvedIdentity
	err := withControlPlaneTxOn(ctx, s.controlPlaneRead, true, func(ctx context.Context) error {
		var err error
		resolved, err = s.resolveIdentity(ctx, s.getQueryExecutor(ctx), provider, providerID)
		return err
	})
	if err != nil {
		return nil, w.Wrapf(err, "resolve identity")
	}
	return resolved, nil
}

// resolveIdentity is ResolveIdentity on the control-plane read transaction it
// is handed.
func (s *PostgresStore) resolveIdentity(ctx context.Context, executor QueryExecutor, provider string, providerID string) (*business.ResolvedIdentity, error) {
	w := wool.Get(ctx).In("ResolveIdentity")
	var err error

	// Step 1: Find user by provider identity
	var userID string
	err = executor.QueryRow(ctx, `
		SELECT u.uuid FROM users u
		JOIN user_identities ui ON u.uuid = ui.user_uuid
		WHERE ui.provider = $1 AND ui.provider_id = $2`,
		provider, providerID,
	).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &business.ResolvedIdentity{Found: false}, nil
		}
		return nil, w.Wrapf(err, "failed to resolve identity")
	}

	// Step 2: Find primary org and org role
	var orgID string
	var orgRole string
	err = executor.QueryRow(ctx, `
		SELECT org_id, role FROM organization_members
		WHERE user_id = $1
		ORDER BY joined_at ASC LIMIT 1`,
		userID,
	).Scan(&orgID, &orgRole)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, w.Wrapf(err, "failed to get user org")
	}

	// Step 3: Check platform role
	var platformRole string
	err = executor.QueryRow(ctx, `
		SELECT platform_role FROM platform_admins WHERE user_id = $1`,
		userID,
	).Scan(&platformRole)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, w.Wrapf(err, "failed to get platform role")
	}

	// Step 4: Get role names (backward compat, deprecated)
	roleQuery := `
		SELECT DISTINCT r.name FROM roles r
		JOIN role_assignments ra ON r.id = ra.role_id
		WHERE (
			(ra.subject_kind = 'principal' AND ra.subject_id = $1)
			OR (ra.subject_kind = 'team' AND ra.subject_id IN (
				SELECT team_id FROM team_members WHERE user_id = $1
			))
		)`
	var rows pgx.Rows
	if orgID == "" {
		// A user may legitimately exist before joining or creating an
		// organization. Do not bind "" to a UUID column: PostgreSQL parses
		// parameters by column type before it can evaluate an OR expression.
		rows, err = executor.Query(ctx, roleQuery+` AND ra.org_id IS NULL`, userID)
	} else {
		rows, err = executor.Query(ctx,
			roleQuery+` AND (ra.org_id IS NULL OR ra.org_id = $2)`, userID, orgID,
		)
	}
	if err != nil {
		return nil, w.Wrapf(err, "failed to get user roles")
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, w.Wrapf(err, "failed to scan role")
		}
		roles = append(roles, name)
	}
	if err := rows.Err(); err != nil {
		return nil, w.Wrapf(err, "failed iterating user roles")
	}

	// Update last_used on identity
	_, _ = executor.Exec(ctx, `
		UPDATE user_identities SET last_used = CURRENT_TIMESTAMP
		WHERE provider = $1 AND provider_id = $2`,
		provider, providerID,
	)

	return &business.ResolvedIdentity{
		UserID:       userID,
		OrgID:        orgID,
		OrgRole:      orgRole,
		PlatformRole: platformRole,
		Roles:        roles,
		Found:        true,
	}, nil
}

// ── Platform admin store methods ────────────────────────────────

// GetPlatformRole returns the platform role for a user, or "" if not a platform admin.
func (s *PostgresStore) GetPlatformRole(ctx context.Context, userID string) (string, error) {
	var result string
	err := s.readGlobalCatalog(ctx, func(ctx context.Context, q QueryExecutor) error {
		var err error
		result, err = s.getPlatformRoleIn(ctx, q, userID)
		return err
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

func (s *PostgresStore) getPlatformRoleIn(ctx context.Context, q QueryExecutor, userID string) (string, error) {
	w := wool.Get(ctx).In("GetPlatformRole")
	if strings.TrimSpace(userID) == "" {
		return "", status.Error(codes.InvalidArgument, "user id required")
	}
	executor := q

	var role string
	err := executor.QueryRow(ctx, `
		SELECT platform_role FROM platform_admins WHERE user_id = $1`,
		userID,
	).Scan(&role)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return "", w.Wrapf(err, "failed to get platform role")
	}
	return role, nil
}

// GrantPlatformRole grants a platform role to a user.
func (s *PostgresStore) GrantPlatformRole(ctx context.Context, userID, role, grantedBy string) error {
	w := wool.Get(ctx).In("GrantPlatformRole")
	executor := s.getQueryExecutor(ctx)

	_, err := executor.Exec(ctx, `
		INSERT INTO platform_admins (user_id, platform_role, granted_by)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE SET platform_role = $2, granted_by = $3, granted_at = CURRENT_TIMESTAMP`,
		userID, role, grantedBy,
	)
	if err != nil {
		return w.Wrapf(err, "failed to grant platform role")
	}
	return nil
}

// RevokePlatformRole removes a user's platform admin status.
func (s *PostgresStore) RevokePlatformRole(ctx context.Context, userID string) error {
	w := wool.Get(ctx).In("RevokePlatformRole")
	executor := s.getQueryExecutor(ctx)

	_, err := executor.Exec(ctx, `DELETE FROM platform_admins WHERE user_id = $1`, userID)
	if err != nil {
		return w.Wrapf(err, "failed to revoke platform role")
	}
	return nil
}

// ListPlatformAdmins returns all platform admins.
func (s *PostgresStore) ListPlatformAdmins(ctx context.Context) ([]business.PlatformAdmin, error) {
	var result []business.PlatformAdmin
	err := s.readGlobalCatalog(ctx, func(ctx context.Context, q QueryExecutor) error {
		var err error
		result, err = s.listPlatformAdminsIn(ctx, q)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *PostgresStore) listPlatformAdminsIn(ctx context.Context, q QueryExecutor) ([]business.PlatformAdmin, error) {
	w := wool.Get(ctx).In("ListPlatformAdmins")
	executor := q

	rows, err := executor.Query(ctx, `
		SELECT user_id, platform_role, granted_by, granted_at
		FROM platform_admins ORDER BY granted_at`)
	if err != nil {
		return nil, w.Wrapf(err, "failed to list platform admins")
	}
	defer rows.Close()

	var admins []business.PlatformAdmin
	for rows.Next() {
		var a business.PlatformAdmin
		var grantedBy *string
		if err := rows.Scan(&a.UserID, &a.PlatformRole, &grantedBy, &a.GrantedAt); err != nil {
			return nil, w.Wrapf(err, "failed to scan platform admin")
		}
		if grantedBy != nil {
			a.GrantedBy = *grantedBy
		}
		admins = append(admins, a)
	}
	return admins, nil
}

// (Removed: ListRoleAssignmentsForUser was dead code with no
// orgID filter and no RLS-wrap requirement. The Service-layer
// ListRoleAssignments — defined on the same store via the org-
// scoped path — replaces it. If a future caller needs cross-org
// "all assignments for user X", add a new method that's explicitly
// WithControlPlane-only and uses a distinct name.)
