package infra

// A composed module's declared audit event types (business.HostAuditEventTypeStore,
// migration 94): the set the audit interface's DeclareEventTypes replaces
// whole and its Emit reads. Both run under the control plane: the table is
// global, as a module's composition is.

import (
	"context"

	"accounts/pkg/business"
)

var _ business.HostAuditEventTypeStore = (*PostgresStore)(nil)

// HostAuditEventTypes is the module's set, sorted by name.
func (s *PostgresStore) HostAuditEventTypes(ctx context.Context, module string) ([]business.HostAuditEventType, error) {
	rows, err := s.getQueryExecutor(ctx).Query(ctx,
		`SELECT name, description FROM host_audit_event_types WHERE module = $1 ORDER BY name`, module)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []business.HostAuditEventType
	for rows.Next() {
		var t business.HostAuditEventType
		if err := rows.Scan(&t.Name, &t.Description); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ReplaceHostAuditEventTypes makes types the module's whole set, in the
// caller's transaction, and reports whether the set changed. The module's
// rows are locked first, so two declarations of one module are applied one
// after the other and the set held is one of the two, never a mix.
func (s *PostgresStore) ReplaceHostAuditEventTypes(ctx context.Context, module string, types []business.HostAuditEventType) (bool, error) {
	q := s.getQueryExecutor(ctx)
	if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('host_audit_event_types/' || $1, 0))`, module); err != nil {
		return false, err
	}
	held, err := s.HostAuditEventTypes(ctx, module)
	if err != nil {
		return false, err
	}
	if len(held) == len(types) {
		same := true
		for i := range held {
			same = same && held[i] == types[i]
		}
		if same {
			return false, nil
		}
	}
	names, descriptions := make([]string, 0, len(types)), make([]string, 0, len(types))
	for _, t := range types {
		names, descriptions = append(names, t.Name), append(descriptions, t.Description)
	}
	if _, err := q.Exec(ctx, `DELETE FROM host_audit_event_types WHERE module = $1 AND NOT (name = ANY($2))`, module, names); err != nil {
		return false, err
	}
	_, err = q.Exec(ctx, `
		INSERT INTO host_audit_event_types (module, name, description)
		SELECT $1, declared.name, declared.description FROM unnest($2::text[], $3::text[]) AS declared(name, description)
		ON CONFLICT (module, name) DO UPDATE SET description = EXCLUDED.description, declared_at = now()
		WHERE host_audit_event_types.description IS DISTINCT FROM EXCLUDED.description`, module, names, descriptions)
	return err == nil, err
}
