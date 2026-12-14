package infra

// The authority core's kill switches over this host's Postgres
// (authority.SuspensionTx, migration 82): one row per suspension, written
// when it is placed and once more when it is lifted, never deleted. The
// methods are coreTx's, so a suspension commits in the transaction that
// journals it, and every issuance and every check reads the standing ones in
// the snapshot it decides in, Read's and Write's and the question snapshot's
// alike.

import (
	"errors"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/jackc/pgx/v5"
)

var _ authority.SuspensionTx = coreTx{}

const coreSuspensionColumns = `id, kind, subject, organization_id, generation, reason, suspended_by, by_host, suspended_at,
	resumed_by, resumed_by_host, resumed_at, resume_reason`

func scanCoreSuspension(row pgx.Row) (domain.Suspension, error) {
	var su domain.Suspension
	var kind string
	var generation int64
	var resumed *time.Time
	if err := row.Scan(&su.ID, &kind, &su.Subject, &su.Organization, &generation, &su.Reason, &su.SuspendedBy, &su.ByHost, &su.SuspendedAt,
		&su.ResumedBy, &su.ResumedByHost, &resumed, &su.ResumeReason); err != nil {
		return su, err
	}
	su.Kind, su.Generation, su.SuspendedAt = domain.SubjectKind(kind), uint64(generation), su.SuspendedAt.UTC()
	if resumed != nil {
		su.ResumedAt = resumed.UTC()
	}
	return su, nil
}

// Suspension answers one by id, ErrNotFound when there is none.
func (t coreTx) Suspension(id string) (domain.Suspension, error) {
	su, err := scanCoreSuspension(t.q.QueryRow(t.ctx, `SELECT `+coreSuspensionColumns+` FROM public.authority_core_suspensions WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Suspension{}, coreMissing("suspension", id)
	}
	return su, err
}

func (t coreTx) suspensionsWhere(where string, args ...any) ([]domain.Suspension, error) {
	rows, err := t.q.Query(t.ctx, `SELECT `+coreSuspensionColumns+` FROM public.authority_core_suspensions WHERE `+where+` ORDER BY placed_seq`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Suspension, error) { return scanCoreSuspension(row) })
}

// Suspensions lists every suspension that holds at organization, lifted ones
// included, in the order they were placed: its own and those placed for every
// organization. An empty organization lists every one the store keeps.
func (t coreTx) Suspensions(organization string) ([]domain.Suspension, error) {
	return t.suspensionsWhere(`($1 = '' OR organization_id = '' OR organization_id = $1)`, organization)
}

// StandingSuspensions is Suspensions without the lifted ones: what every
// issuance and every check reads. An empty organization answers only those
// placed for every organization.
func (t coreTx) StandingSuspensions(organization string) ([]domain.Suspension, error) {
	return t.suspensionsWhere(`resumed_at IS NULL AND (organization_id = '' OR organization_id = $1)`, organization)
}

// PutSuspension keeps one by id, at the place it was first put: the lift of a
// suspension updates its row and never its order.
func (t coreTx) PutSuspension(su domain.Suspension) error {
	if err := t.mustWrite(); err != nil {
		return err
	}
	var resumed *time.Time
	if !su.ResumedAt.IsZero() {
		at := su.ResumedAt.UTC()
		resumed = &at
	}
	_, err := t.q.Exec(t.ctx, `
		INSERT INTO public.authority_core_suspensions (id, kind, subject, organization_id, generation, reason, suspended_by, by_host, suspended_at,
		       resumed_by, resumed_by_host, resumed_at, resume_reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, subject = EXCLUDED.subject, organization_id = EXCLUDED.organization_id,
		       generation = EXCLUDED.generation, reason = EXCLUDED.reason, suspended_by = EXCLUDED.suspended_by, by_host = EXCLUDED.by_host,
		       suspended_at = EXCLUDED.suspended_at, resumed_by = EXCLUDED.resumed_by, resumed_by_host = EXCLUDED.resumed_by_host,
		       resumed_at = EXCLUDED.resumed_at, resume_reason = EXCLUDED.resume_reason`,
		su.ID, string(su.Kind), su.Subject, su.Organization, int64(su.Generation), su.Reason, su.SuspendedBy, su.ByHost, su.SuspendedAt.UTC(),
		su.ResumedBy, su.ResumedByHost, resumed, su.ResumeReason)
	return err
}
