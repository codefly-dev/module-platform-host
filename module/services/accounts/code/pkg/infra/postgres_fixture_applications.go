package infra

import (
	"context"

	"github.com/codefly-dev/core/wool"

	"accounts/pkg/business"
)

// What a selected fixture has already applied to this store (migration 88).
// The host's start reads it before it applies the fixture and records each
// part once applied; both run on the control plane, where the caller opened
// the transaction.

var _ business.FixtureApplicationStore = (*PostgresStore)(nil)

func (s *PostgresStore) FixtureApplications(ctx context.Context, fixture string) (map[string]business.FixtureApplication, error) {
	w := wool.Get(ctx).In("FixtureApplications")
	rows, err := s.getQueryExecutor(ctx).Query(ctx, `SELECT part, digest, detail FROM public.fixture_applications WHERE fixture = $1`, fixture)
	if err != nil {
		return nil, w.Wrapf(err, "failed to read what the fixture applied")
	}
	defer rows.Close()
	out := map[string]business.FixtureApplication{}
	for rows.Next() {
		var part string
		var application business.FixtureApplication
		if err := rows.Scan(&part, &application.Digest, &application.Detail); err != nil {
			return nil, w.Wrapf(err, "failed to read what the fixture applied")
		}
		out[part] = application
	}
	return out, rows.Err()
}

func (s *PostgresStore) RecordFixtureApplication(ctx context.Context, fixture, part string, application business.FixtureApplication) error {
	w := wool.Get(ctx).In("RecordFixtureApplication")
	detail := application.Detail
	if len(detail) == 0 {
		detail = []byte(`{}`)
	}
	if _, err := s.getQueryExecutor(ctx).Exec(ctx, `
		INSERT INTO public.fixture_applications (fixture, part, digest, detail) VALUES ($1, $2, $3, $4)
		ON CONFLICT (fixture, part) DO UPDATE SET digest = EXCLUDED.digest, detail = EXCLUDED.detail, applied_at = now()`,
		fixture, part, application.Digest, detail); err != nil {
		return w.Wrapf(err, "failed to record what the fixture applied")
	}
	return nil
}
