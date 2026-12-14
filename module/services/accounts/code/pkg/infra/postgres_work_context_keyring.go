package infra

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/jackc/pgx/v5"

	"accounts/pkg/business"
)

// The Work Context signing key ring (migration 87).
//
// work_context_signing_keys is a control-plane-owned platform relation (no
// tenant column, no RLS). Every process of the host reads the published keys
// here at every verification and every step of a rotation is one transaction
// serialized by an advisory lock, so the processes agree on which keys are
// published and take one step between them. `since` is the database's clock,
// never a replica's.

// PublishedWorkContextKeys are the keys published now (next, current,
// previous), without their private halves. Inside an authority question's
// snapshot (WithAuthoritySnapshot) they are read from it, as every other
// read of the question is: no second connection is taken, and the question
// decides from one instant.
func (s *PostgresStore) PublishedWorkContextKeys(ctx context.Context) ([]business.WorkContextRingKey, error) {
	const published = `
		SELECT key_id, state, algorithm, public_key, since FROM public.work_context_signing_keys
		 WHERE state <> 'retired' ORDER BY since DESC, key_id`
	read := func(ctx context.Context, q QueryExecutor) ([]business.WorkContextRingKey, error) {
		rows, err := q.Query(ctx, published)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []business.WorkContextRingKey
		for rows.Next() {
			var (
				key   business.WorkContextRingKey
				state string
			)
			if err := rows.Scan(&key.ID, &state, &key.Algorithm, &key.Public, &key.Since); err != nil {
				return nil, err
			}
			key.State = authority.KeyState(state)
			out = append(out, key)
		}
		return out, rows.Err()
	}
	if snap := snapshotOf(ctx, s); snap != nil {
		keys, err := read(snap.ctx, snap.reads)
		if err != nil {
			return nil, err
		}
		return keys, snap.reads.failure()
	}
	var keys []business.WorkContextRingKey
	recordControlPlane(ctx)
	err := s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context) (err error) {
		keys, err = read(ctx, s.getQueryExecutor(ctx))
		return err
	})
	return keys, err
}

// CurrentWorkContextKey is the key that signs now, with its sealed private
// half; false when the ring is empty.
func (s *PostgresStore) CurrentWorkContextKey(ctx context.Context) (business.WorkContextRingKey, bool, error) {
	key := business.WorkContextRingKey{State: authority.KeyCurrent}
	recordControlPlane(ctx)
	err := s.withControlPlaneTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context) error {
		return s.getQueryExecutor(ctx).QueryRow(ctx, `
			SELECT key_id, algorithm, public_key, since, COALESCE(private_key_sealed, '')
			  FROM public.work_context_signing_keys WHERE state = 'current'`).
			Scan(&key.ID, &key.Algorithm, &key.Public, &key.Since, &key.Sealed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return business.WorkContextRingKey{}, false, nil
	}
	return key, err == nil, err
}

// workContextKeyStateOrder writes the keys leaving a state before the keys
// entering it, so the one-current and one-next indexes hold at every
// statement of a promotion.
var workContextKeyStateOrder = []authority.KeyState{business.WorkContextKeyRetired, authority.KeyPrevious, authority.KeyCurrent, authority.KeyNext}

// ChangeWorkContextKeyring runs change as one transaction that commits
// whatever its caller holds, serialized across every process by one
// transaction-scoped advisory lock: change is given the database's clock and
// every key the ring ever held, and the keys it answers are written. A key id
// already held is written only for the key material it names.
func (s *PostgresStore) ChangeWorkContextKeyring(ctx context.Context, change func(now time.Time, ring []business.WorkContextRingKey) ([]business.WorkContextRingKey, error)) error {
	recordControlPlane(ctx)
	return s.withIndependentControlPlaneWrite(ctx, func(ctx context.Context) error {
		q := s.getQueryExecutor(ctx)
		if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('work-context-signing-keys',0))`); err != nil {
			return err
		}
		var now time.Time
		if err := q.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		rows, err := q.Query(ctx, `
			SELECT key_id, state, algorithm, public_key, since, COALESCE(private_key_sealed, '')
			  FROM public.work_context_signing_keys ORDER BY since, key_id`)
		if err != nil {
			return err
		}
		var held []business.WorkContextRingKey
		for rows.Next() {
			var (
				key   business.WorkContextRingKey
				state string
			)
			if err := rows.Scan(&key.ID, &state, &key.Algorithm, &key.Public, &key.Since, &key.Sealed); err != nil {
				rows.Close()
				return err
			}
			key.State = authority.KeyState(state)
			held = append(held, key)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		write, err := change(now, held)
		if err != nil {
			return err
		}
		slices.SortStableFunc(write, func(a, b business.WorkContextRingKey) int {
			return slices.Index(workContextKeyStateOrder, a.State) - slices.Index(workContextKeyStateOrder, b.State)
		})
		for _, key := range write {
			if !slices.Contains(workContextKeyStateOrder, key.State) {
				return fmt.Errorf("work context key %s: %q is no state of a ring key", key.ID, key.State)
			}
			// A retired key's private half is destroyed. A held key keeps the
			// sealed half it was published with: a step moves its state alone.
			tag, err := q.Exec(ctx, `
				INSERT INTO public.work_context_signing_keys (key_id, state, algorithm, public_key, private_key_sealed, since)
				VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6)
				ON CONFLICT (key_id) DO UPDATE SET state = EXCLUDED.state, since = EXCLUDED.since,
				       private_key_sealed = CASE WHEN EXCLUDED.state = 'retired' THEN NULL ELSE public.work_context_signing_keys.private_key_sealed END
				 WHERE public.work_context_signing_keys.public_key = EXCLUDED.public_key
				   AND public.work_context_signing_keys.algorithm = EXCLUDED.algorithm
				   AND public.work_context_signing_keys.state <> 'retired'`,
				key.ID, string(key.State), key.Algorithm, key.Public, key.Sealed, key.Since)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("work context key %s is held with other key material, or was retired: a key id names one key for ever", key.ID)
			}
		}
		return nil
	})
}

var _ business.WorkContextKeyringStore = (*PostgresStore)(nil)
