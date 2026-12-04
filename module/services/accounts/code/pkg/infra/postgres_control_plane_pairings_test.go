//go:build !pure

package infra_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefly-dev/core/workcontext"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
)

// transactionState identifies the transaction a statement runs in — its
// backend and its start — and what it runs as.
type transactionState struct {
	backend   int
	started   time.Time
	isolation string
	readOnly  string
	role      string
}

func currentTransaction(ctx context.Context) (state transactionState, err error) {
	err = storetx.Tx(ctx).QueryRow(ctx, `SELECT pg_backend_pid(), transaction_timestamp(),
		current_setting('transaction_isolation'), current_setting('transaction_read_only'), current_user::text`).
		Scan(&state.backend, &state.started, &state.isolation, &state.readOnly, &state.role)
	return state, err
}

// What each kind runs as when it opens its own transaction.
var controlPlaneKindState = map[string]struct{ isolation, readOnly string }{
	"write":          {"read committed", "off"}, // the database default here
	"read":           {"repeatable read", "on"},
	"serializable":   {"serializable", "off"},
	"read committed": {"read committed", "off"},
	"independent":    {"read committed", "off"},
}

// Every pairing of a caller's control-plane transaction and one asked inside
// it has one behaviour, decided by kind: the same kind joins the caller's
// transaction, a different kind opens its own on the capability of its kind
// at the isolation and access it asked for, and an independent write never
// joins — inside a READ COMMITTED write, which shares its capability, it is
// refused. A read-only snapshot never runs on a caller's write.
func TestEveryControlPlaneTransactionPairingIsDeliberate(t *testing.T) {
	for _, outer := range infra.ControlPlaneKinds {
		if outer == "independent" {
			continue // nothing runs inside a consumed nonce
		}
		for _, inner := range infra.ControlPlaneKinds {
			t.Run(outer+" then "+inner, func(t *testing.T) {
				var outerState, innerState transactionState
				err := testStore.WithControlPlaneKind(testCtx, outer, func(ctx context.Context) error {
					var err error
					if outerState, err = currentTransaction(ctx); err != nil {
						return err
					}
					return testStore.WithControlPlaneKind(ctx, inner, func(ctx context.Context) error {
						innerState, err = currentTransaction(ctx)
						return err
					})
				})
				if outer == "read committed" && inner == "independent" {
					require.ErrorIs(t, err, scopedpostgres.ErrNestedTransaction,
						"an independent write never joins, and shares its capability with READ COMMITTED writes")
					return
				}
				require.NoError(t, err)
				require.Equal(t, "app_control_plane", innerState.role)
				joined := innerState.backend == outerState.backend && innerState.started.Equal(outerState.started)
				if outer == inner {
					require.True(t, joined, "the same kind joins its caller's transaction")
					return
				}
				require.False(t, joined, "a different kind opens a transaction of its own")
				want := controlPlaneKindState[inner]
				require.Equal(t, want.isolation, innerState.isolation)
				require.Equal(t, want.readOnly, innerState.readOnly)
			})
		}
	}
}

// A consumed nonce stays spent when the transaction its caller holds rolls
// back: the consumption commits on its own, so the capability it guards cannot
// be replayed.
func TestAConsumedNonceStaysSpentWhenItsCallerRollsBack(t *testing.T) {
	replay := testStore.AuthorityCoreReplay()
	nonce := "nonce-" + business.NewIDString()
	failure := errors.New("the caller's step after the consumption failed")
	for _, kind := range []string{"write", "serializable", "read"} {
		err := testStore.WithControlPlaneKind(testCtx, kind, func(ctx context.Context) error {
			if err := replay.Consume(ctx, nonce, time.Now().Add(time.Hour)); err != nil {
				return err
			}
			return failure
		})
		if kind == "write" {
			require.ErrorIs(t, err, failure)
			continue
		}
		require.ErrorIs(t, err, workcontext.ErrReplayed, "the nonce was spent by the first caller, whose transaction rolled back")
	}
	require.ErrorIs(t, replay.Consume(testCtx, nonce, time.Now().Add(time.Hour)), workcontext.ErrReplayed, "the nonce stays spent")
}
