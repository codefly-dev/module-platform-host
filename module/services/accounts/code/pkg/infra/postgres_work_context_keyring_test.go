//go:build !pure

package infra_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
	"accounts/pkg/keyservice"
)

// The Work Context key ring over the real store (migration 88): what a
// rotation does to what verifies, at one process and at two.
//
// A process is a business.Service of its own over the test store, opened with
// the key its key service delivered, as a host start opens it. What stands for
// a capability here is what a verifier holds of one: the id of the key that
// signed it and a signature under that key. It is signed with the key the
// process signs with (WorkContextSigningKey, what the authority core and the
// Work Context service are handed) and verified with the keys the process
// publishes (WorkContextVerificationKeys, what both read at every
// verification). The capabilities themselves, issued and checked over the
// wire through a rotation, are the conformance suite's production case in
// pkg/adapters.

// ringProcess is one process of the host over the test store.
type ringProcess struct {
	t   *testing.T
	svc *business.Service
}

// ringOverlap is a rotation's overlap, as a host's configuration states it.
type ringOverlap struct{ prepublication, retention time.Duration }

// startRingProcess starts a process with the key its key service delivered.
func startRingProcess(t *testing.T, keyID string, key ed25519.PrivateKey, overlap ringOverlap) ringProcess {
	t.Helper()
	svc, err := business.NewService(testStore)
	require.NoError(t, err)
	cipher, err := keyservice.NewCipher(reversibleSealer{tag: "ring-test"}, nil)
	require.NoError(t, err)
	svc.SetWorkContextKeyCustody(business.WorkContextKeyCustody{Cipher: cipher, Prepublication: overlap.prepublication, Retention: overlap.retention})
	require.NoError(t, svc.OpenWorkContextKeyring(testCtx, keyID, key))
	return ringProcess{t: t, svc: svc}
}

// emptyRing leaves the store with no ring, before the test and after it: the
// ring is the host's, one per store, and the other tests of this package
// each start a host with a key of their own.
func emptyRing(t *testing.T) {
	t.Helper()
	empty := func() { asStoreOwner(t, `DELETE FROM public.work_context_signing_keys`) }
	empty()
	t.Cleanup(empty)
}

// ringRows reads the ring's rows as the store's owner.
func ringRows(t *testing.T, query string, into ...any) {
	t.Helper()
	conn, err := pgx.Connect(testCtx, storeSecret(t, "owner-connection"))
	require.NoError(t, err)
	defer conn.Close(context.Background()) //nolint:errcheck // closing a test fixture connection
	require.NoError(t, conn.QueryRow(testCtx, query).Scan(into...))
}

func deliveredKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	id := business.NewIDString()
	return "delivered-" + id[len(id)-12:], key
}

// signedByRing stands for a capability: the key that signed it and its
// signature.
type signedByRing struct {
	keyID     string
	message   []byte
	signature []byte
}

func (p ringProcess) issue() signedByRing {
	p.t.Helper()
	id, key, err := p.svc.WorkContextSigningKey()
	require.NoError(p.t, err)
	message := []byte("capability " + business.NewIDString())
	return signedByRing{keyID: id, message: message, signature: ed25519.Sign(key, message)}
}

// verifies answers whether the process admits c now: by the key c names, when
// the process publishes it.
func (p ringProcess) verifies(c signedByRing) (bool, error) {
	keys, err := p.svc.WorkContextVerificationKeys(testCtx)
	if err != nil {
		return false, err
	}
	public, published := keys[c.keyID]
	return published && ed25519.Verify(public, c.message, c.signature), nil
}

func (p ringProcess) admits(c signedByRing) bool {
	p.t.Helper()
	ok, err := p.verifies(c)
	require.NoError(p.t, err)
	return ok
}

func (p ringProcess) published() map[string]authority.KeyState {
	p.t.Helper()
	keys, err := p.svc.PublishedWorkContextKeys(testCtx)
	require.NoError(p.t, err)
	out := map[string]authority.KeyState{}
	for _, key := range keys {
		out[key.ID] = key.State
	}
	return out
}

func (p ringProcess) signsWith() string {
	p.t.Helper()
	id, _, err := p.svc.WorkContextSigningKey()
	require.NoError(p.t, err)
	return id
}

// One rotation, step by step: a key is published before it signs and signs
// nothing while it is next; promoted, it signs and the key it replaces stays
// published, so what that key signed is admitted through the overlap; a
// promotion is refused before the prepublication has passed and a replaced
// key is not retired before the retention has; retired, the key verifies
// nothing, and a start that is delivered it again does not sign with it.
func TestAWorkContextKeyRotationOverlapsAndARetiredKeyVerifiesNothing(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	host := startRingProcess(t, first, key, ringOverlap{})
	require.Equal(t, map[string]authority.KeyState{first: authority.KeyCurrent}, host.published())
	before := host.issue()
	require.Equal(t, first, before.keyID)
	require.True(t, host.admits(before))

	require.ErrorContains(t, host.svc.PromoteWorkContextKey(testCtx), "no next key is published")
	require.Equal(t, first, host.signsWith(), "a refused promotion changes nothing")

	next, err := host.svc.PublishNextWorkContextKey(testCtx)
	require.NoError(t, err)
	require.NotEqual(t, first, next)
	require.Equal(t, map[string]authority.KeyState{first: authority.KeyCurrent, next: authority.KeyNext}, host.published())
	require.Equal(t, first, host.issue().keyID, "a key published as next signs nothing")
	_, err = host.svc.PublishNextWorkContextKey(testCtx)
	require.ErrorContains(t, err, "already published as next", "a ring holds one next key")

	// A host whose verifiers refresh Keys every hour: the key published a
	// moment ago does not sign yet.
	patient := startRingProcess(t, first, key, ringOverlap{prepublication: time.Hour, retention: time.Hour})
	require.ErrorContains(t, patient.svc.PromoteWorkContextKey(testCtx), "signs nothing before")
	require.Equal(t, authority.KeyNext, host.published()[next])

	require.NoError(t, host.svc.PromoteWorkContextKey(testCtx))
	require.Equal(t, map[string]authority.KeyState{first: authority.KeyPrevious, next: authority.KeyCurrent}, host.published())
	after := host.issue()
	require.Equal(t, next, after.keyID)
	require.True(t, host.admits(before), "what the previous key signed is admitted while it is published")
	require.True(t, host.admits(after))

	// The rotation's timer, at a host that keeps a replaced key an hour:
	// nothing is due, and the previous key stays.
	events, err := patient.svc.RotateWorkContextKeys(testCtx, 0, nil)
	require.NoError(t, err)
	require.Empty(t, events)
	require.True(t, host.admits(before), "a replaced key is not retired before its retention has passed")

	// At a host whose retention has passed, the same timer retires it.
	events, err = host.svc.RotateWorkContextKeys(testCtx, 0, nil)
	require.NoError(t, err)
	require.Equal(t, []business.WorkContextKeyEvent{{Step: authority.RotationRetired, KeyID: first}}, events)
	require.Equal(t, map[string]authority.KeyState{next: authority.KeyCurrent}, host.published())
	require.False(t, host.admits(before), "what a retired key signed is refused")
	require.True(t, host.admits(after))
	var kept, sealed int
	ringRows(t, `SELECT count(*), count(private_key_sealed) FROM public.work_context_signing_keys WHERE state = 'retired'`, &kept, &sealed)
	require.Equal(t, 1, kept, "a retired key's row is kept, so its id is never published again")
	require.Zero(t, sealed, "a retired key holds no private half")
	ringRows(t, `SELECT count(*), count(private_key_sealed) FROM public.work_context_signing_keys WHERE state = 'current'`, &kept, &sealed)
	require.Equal(t, 1, sealed, "the version the rotation created is kept sealed")

	// The host starts again, delivered the key it retired: the ring's key
	// signs, opened from its sealed half, and the retired key is still
	// published nowhere.
	restarted := startRingProcess(t, first, key, ringOverlap{})
	require.Equal(t, next, restarted.signsWith())
	require.Equal(t, map[string]authority.KeyState{next: authority.KeyCurrent}, restarted.published())
	require.False(t, restarted.admits(before))
	require.True(t, restarted.admits(after))
	require.True(t, host.admits(restarted.issue()))

	// A key id names one key for ever: other key material under the id the
	// ring retired is refused at a start.
	_, other, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	impostor, err := business.NewService(testStore)
	require.NoError(t, err)
	require.ErrorContains(t, impostor.OpenWorkContextKeyring(testCtx, first, other), "a key id names one key for ever")
}

// A key that must no longer be believed is withdrawn at once, whatever the
// retention says, and what it signed is refused from the next verification.
// The key that signs is never withdrawn: named as distrusted, it is rotated
// away from first, one step per call of the timer.
func TestAWithdrawnWorkContextKeyVerifiesNothingFromTheNextCheck(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	host := startRingProcess(t, first, key, ringOverlap{retention: time.Hour})
	before := host.issue()
	next, err := host.svc.PublishNextWorkContextKey(testCtx)
	require.NoError(t, err)
	require.NoError(t, host.svc.PromoteWorkContextKey(testCtx))
	after := host.issue()
	require.True(t, host.admits(before))

	require.ErrorContains(t, host.svc.WithdrawWorkContextKey(testCtx, next), "signs now")
	require.ErrorContains(t, host.svc.WithdrawWorkContextKey(testCtx, "no-such-key"), "not a previous key")
	require.NoError(t, host.svc.WithdrawWorkContextKey(testCtx, first))
	require.Equal(t, map[string]authority.KeyState{next: authority.KeyCurrent}, host.published())
	require.False(t, host.admits(before), "what a withdrawn key signed is refused, inside its retention")
	require.True(t, host.admits(after), "what the current key signed is untouched")
	require.ErrorContains(t, host.svc.WithdrawWorkContextKey(testCtx, first), "not a previous key", "a withdrawn key is withdrawn once")

	// The key that signs is distrusted: the timer publishes a version, then
	// promotes it, then withdraws the distrusted key, one step per call.
	steps := func() []business.WorkContextKeyEvent {
		t.Helper()
		events, err := host.svc.RotateWorkContextKeys(testCtx, 0, []string{next, first})
		require.NoError(t, err)
		return events
	}
	published := steps()
	require.Len(t, published, 1)
	require.Equal(t, authority.RotationPublished, published[0].Step)
	third := published[0].KeyID
	require.Equal(t, next, host.signsWith(), "a distrusted key signs until another was published and promoted")
	require.Equal(t, []business.WorkContextKeyEvent{{Step: authority.RotationPromoted, KeyID: third}, {Step: business.WorkContextKeyWithdrawn, KeyID: next}}, steps())
	require.Equal(t, third, host.signsWith())
	require.False(t, host.admits(after))
	require.True(t, host.admits(host.issue()))
	require.Empty(t, steps(), "a rotation that is finished takes no step")
	require.Equal(t, map[string]authority.KeyState{third: authority.KeyCurrent}, host.published())
}

// Two processes over one store read one ring. What one publishes the other
// publishes, what one promotes the other verifies at once and signs with as
// soon as it follows, and what one withdraws the other refuses from its next
// verification. Asked to rotate at the same moment they create one version
// between them. A process started later reads the same ring.
func TestTwoProcessesReadOneWorkContextKeyRing(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	overlap := ringOverlap{retention: time.Hour}
	a := startRingProcess(t, first, key, overlap)
	b := startRingProcess(t, first, key, overlap)
	before := b.issue()

	next, err := a.svc.PublishNextWorkContextKey(testCtx)
	require.NoError(t, err)
	require.Equal(t, a.published(), b.published())
	require.Equal(t, authority.KeyNext, b.published()[next])

	require.NoError(t, a.svc.PromoteWorkContextKey(testCtx))
	after := a.issue()
	require.Equal(t, next, after.keyID)
	require.Equal(t, a.published(), b.published())
	require.True(t, b.admits(after), "the other process verifies what the promoted key signs, before it follows")
	require.True(t, a.admits(before))
	// Until it follows, the other process signs with the key it followed
	// last, which is published as previous: what it signs is admitted.
	require.Equal(t, first, b.signsWith())
	require.True(t, a.admits(b.issue()))
	require.NoError(t, b.svc.FollowWorkContextKeyring(testCtx))
	require.Equal(t, next, b.signsWith(), "a process that follows signs with the key the other promoted")
	require.True(t, a.admits(b.issue()))

	require.NoError(t, a.svc.WithdrawWorkContextKey(testCtx, first))
	require.False(t, b.admits(before), "the other process refuses what a withdrawn key signed, from its next verification")
	require.True(t, b.admits(after))
	require.Equal(t, a.published(), b.published())

	// A process started now reads the ring the others left.
	c := startRingProcess(t, first, key, overlap)
	require.Equal(t, next, c.signsWith())
	require.Equal(t, a.published(), c.published())
	require.False(t, c.admits(before))

	// Every process runs the rotation's timer. With the period passed at all
	// of them at once, one version is created and published, never two.
	patient := ringOverlap{prepublication: time.Hour, retention: time.Hour}
	processes := []ringProcess{startRingProcess(t, first, key, patient), startRingProcess(t, first, key, patient), startRingProcess(t, first, key, patient), startRingProcess(t, first, key, patient)}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		events []business.WorkContextKeyEvent
		failed []error
	)
	for _, p := range processes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			taken, err := p.svc.RotateWorkContextKeys(testCtx, time.Nanosecond, nil)
			mu.Lock()
			defer mu.Unlock()
			events = append(events, taken...)
			if err != nil {
				failed = append(failed, err)
			}
		}()
	}
	wg.Wait()
	require.Empty(t, failed)
	require.Len(t, events, 1, "four processes rotating at once take one step between them")
	require.Equal(t, authority.RotationPublished, events[0].Step)
	require.Equal(t, map[string]authority.KeyState{next: authority.KeyCurrent, events[0].KeyID: authority.KeyNext}, a.published())
	var rows int
	ringRows(t, `SELECT count(*) FROM public.work_context_signing_keys`, &rows)
	require.Equal(t, 3, rows, "the first key, withdrawn; the one that signs; the one published next")
}

// Capabilities are issued and verified at two processes while the ring is
// rotated five times through a third. Every capability is signed by a key
// that was published when it was signed, is admitted by both processes at
// once, and is still admitted after every rotation that followed: no
// rotation refuses a live capability, and none is signed by a key a verifier
// could not have read.
func TestWorkContextKeyRotationConcurrentWithIssuance(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	overlap := ringOverlap{retention: time.Hour}
	issuers := []ringProcess{startRingProcess(t, first, key, overlap), startRingProcess(t, first, key, overlap)}
	rotator := startRingProcess(t, first, key, overlap)

	ctx, stop := context.WithCancel(testCtx)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		issued   []signedByRing
		failures []string
	)
	fail := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		failures = append(failures, fmt.Sprintf(format, args...))
	}
	for i, p := range issuers {
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil {
					// The process's timer, at every pass here.
					if err := p.svc.FollowWorkContextKeyring(testCtx); err != nil {
						fail("process %d: follow: %v", i, err)
						return
					}
					keys, err := p.svc.WorkContextVerificationKeys(testCtx)
					if err != nil {
						fail("process %d: read the published keys: %v", i, err)
						return
					}
					c := p.issue()
					if _, published := keys[c.keyID]; !published {
						fail("process %d signed with key %s, which was not published when it was read before signing", i, c.keyID)
					}
					for j, verifier := range issuers {
						if ok, err := verifier.verifies(c); err != nil || !ok {
							fail("process %d refuses a capability process %d just signed with key %s (%v)", j, i, c.keyID, err)
						}
					}
					mu.Lock()
					issued = append(issued, c)
					mu.Unlock()
				}
			}()
		}
	}
	var signers []string
	for range 5 {
		next, err := rotator.svc.PublishNextWorkContextKey(testCtx)
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, rotator.svc.PromoteWorkContextKey(testCtx))
		signers = append(signers, next)
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	wg.Wait()
	require.Empty(t, failures)
	require.NotEmpty(t, issued)
	used := map[string]int{}
	for _, c := range issued {
		used[c.keyID]++
		for j, verifier := range issuers {
			require.True(t, verifier.admits(c), "process %d refuses, after the rotations, a capability key %s signed during them", j, c.keyID)
		}
	}
	require.Greater(t, len(used), 1, "capabilities were signed on both sides of a promotion: %v", used)
	for id := range used {
		require.True(t, id == first || slices.Contains(signers, id), "a capability was signed by key %s, which never was the ring's current key", id)
	}
	require.Len(t, rotator.published(), 6, "the first key and the five that followed it are all published: none was retired inside its retention")
}

// The key service's own key replaced outside the ring's procedure (the
// identity key's runbook, or a local run whose key is a start's own): the
// key delivered now signs, and the one it replaced stays published as
// previous. Once a rotation has moved the ring to a version of its own, the
// key service's key is no longer a Work Context key and replacing it changes
// nothing.
func TestAReplacedKeyServiceKeyStaysPublishedAsPrevious(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	host := startRingProcess(t, first, key, ringOverlap{retention: time.Hour})
	before := host.issue()

	second, replacement := deliveredKey(t)
	restarted := startRingProcess(t, second, replacement, ringOverlap{retention: time.Hour})
	require.Equal(t, map[string]authority.KeyState{first: authority.KeyPrevious, second: authority.KeyCurrent}, restarted.published())
	require.Equal(t, second, restarted.signsWith())
	require.True(t, restarted.admits(before), "what the replaced key signed is admitted while it is published")
	// A process still running on the replaced key cannot sign with the new
	// one, and says so; it goes on verifying.
	require.ErrorIs(t, host.svc.FollowWorkContextKeyring(testCtx), business.ErrWorkContextKeyNotHeld)
	require.True(t, host.admits(restarted.issue()))

	next, err := restarted.svc.PublishNextWorkContextKey(testCtx)
	require.NoError(t, err)
	require.NoError(t, restarted.svc.PromoteWorkContextKey(testCtx))
	third, another := deliveredKey(t)
	later := startRingProcess(t, third, another, ringOverlap{retention: time.Hour})
	require.Equal(t, next, later.signsWith(), "the ring's own version signs whatever the key service delivers")
	require.NotContains(t, later.published(), third)
}

// A step of a rotation waits for the one in flight, at whichever process it
// is taken: the store holds one lock for the ring, and a step that did not
// take it would read the ring another step is changing. Here the step in
// flight is a transaction of the test's own that holds the ring's lock.
func TestAWorkContextKeyRotationStepWaitsForTheOneInFlight(t *testing.T) {
	emptyRing(t)
	first, key := deliveredKey(t)
	host := startRingProcess(t, first, key, ringOverlap{retention: time.Hour})

	conn, err := pgx.Connect(testCtx, storeSecret(t, "owner-connection"))
	require.NoError(t, err)
	defer conn.Close(context.Background()) //nolint:errcheck // closing a test fixture connection
	inFlight, err := conn.Begin(testCtx)
	require.NoError(t, err)
	defer inFlight.Rollback(context.Background()) //nolint:errcheck // a no-op after the rollback below
	_, err = inFlight.Exec(testCtx, `SELECT pg_advisory_xact_lock(hashtextextended('work-context-signing-keys',0))`)
	require.NoError(t, err)

	type published struct {
		id  string
		err error
	}
	taken := make(chan published, 1)
	go func() {
		id, err := host.svc.PublishNextWorkContextKey(testCtx)
		taken <- published{id, err}
	}()
	select {
	case step := <-taken:
		t.Fatalf("a step was taken while another held the ring (published %q, %v)", step.id, step.err)
	case <-time.After(500 * time.Millisecond):
	}
	require.Equal(t, map[string]authority.KeyState{first: authority.KeyCurrent}, host.published(), "the waiting step has published nothing, and reading the ring does not wait")
	require.NoError(t, inFlight.Rollback(testCtx))
	step := <-taken
	require.NoError(t, step.err)
	require.Equal(t, authority.KeyNext, host.published()[step.id])
}
