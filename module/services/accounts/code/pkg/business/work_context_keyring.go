package business

// The Work Context signing keys, as a ring every process of this host reads
// the same way.
//
// The rule is the authority core's (authority.Keyring): a key is published
// before it signs, the key it replaces stays published as previous while what
// it signed may live, and a withdrawn or retired key verifies nothing and its
// id is never published again. The core's ring is one process's memory. This
// host runs several processes over one store, so the ring's state is rows of
// that store (migration 87) and each step of a rotation is one serialized
// transaction over them: the rows are read into the core's ring, the core's
// own step is taken on it, and what it changed is written back. No rule is
// restated here.
//
// What each process holds is only which key it signs with, and it follows
// the store for that (FollowWorkContextKeyring). The published keys are read
// from the store at every verification, so a key withdrawn through one
// process verifies nothing at any other from its next check.
//
// The first key of a ring is the one the key service delivers at start (the
// host's signing key); its private half is never copied to the store. Every
// later version is created by the rotation procedure here, and its private
// half is kept sealed by the key service (the envelope every stored
// credential is sealed in), so any process of the host can sign with it and
// a restarted one finds it.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/core/wool"
	"github.com/codefly-dev/core/workcontext"
)

// WorkContextKeyRetired is the state of a key the ring stopped publishing:
// retired once what it signed had expired, withdrawn at once, or dropped
// before it ever signed. Its row is kept so that its id is never published
// again; its private half is destroyed.
const WorkContextKeyRetired authority.KeyState = "retired"

// Steps of a rotation beyond the three the core names
// (authority.RotationPublished, RotationPromoted, RotationRetired).
const (
	// WorkContextKeyWithdrawn: a previous key was withdrawn at once, because
	// it must no longer be believed.
	WorkContextKeyWithdrawn authority.RotationStep = "withdrawn"
	// WorkContextKeyDropped: a next key was dropped before it signed.
	WorkContextKeyDropped authority.RotationStep = "dropped"
)

// Default overlap of a rotation, the one the authority's reference host
// states. A next key is published fifteen minutes before it signs: longer
// than a verifier keeps a key set it cannot refresh (the hop: fifteen
// minutes). A replaced key stays published twenty minutes: the longest
// capability lifetime (WorkContextMaxTTL) plus five minutes of clock
// allowance.
const (
	DefaultWorkContextKeyPrepublication = 15 * time.Minute
	DefaultWorkContextKeyRetention      = WorkContextMaxTTL + 5*time.Minute
)

// workContextSigningKeyPurposePrefix binds a sealed signing key to its key
// id, so a ciphertext copied to another key's row no longer opens.
const workContextSigningKeyPurposePrefix = "work-context-signing-key:"

// WorkContextSigningKeyPurpose is the purpose a ring key's private half is
// sealed under.
func WorkContextSigningKeyPurpose(keyID string) string {
	return workContextSigningKeyPurposePrefix + keyID
}

// ErrWorkContextKeyringUnavailable reports a rotation step this host cannot
// take: its store keeps no key ring, the ring is not open yet, or no key
// service is wired to seal a new key version.
var ErrWorkContextKeyringUnavailable = errors.New("the Work Context key ring is unavailable")

// ErrWorkContextKeyNotHeld reports that the key that signs now is one this
// process cannot sign with.
var ErrWorkContextKeyNotHeld = errors.New("this process does not hold the Work Context key that signs")

// WorkContextRingKey is one key of the ring as the store keeps it.
type WorkContextRingKey struct {
	ID string
	// State is next, current or previous (published), or
	// WorkContextKeyRetired.
	State     authority.KeyState
	Algorithm string
	Public    []byte
	// Since is when the key entered State, by the store's clock.
	Since time.Time
	// Sealed is the key's private half sealed by the key service. Empty for
	// the key the key service delivers at start, and for a retired key.
	Sealed string
}

// WorkContextKeyringStore keeps the ring. A store that implements it gives
// the host a ring that rotates; over one that does not the host signs with
// the one key its key service delivers and takes no rotation step.
type WorkContextKeyringStore interface {
	// PublishedWorkContextKeys are the keys published now (next, current and
	// previous), without their private halves, read live: from the authority
	// question's own snapshot when ctx carries one, so a key withdrawn before
	// a question started verifies nothing in it.
	PublishedWorkContextKeys(ctx context.Context) ([]WorkContextRingKey, error)
	// CurrentWorkContextKey is the key that signs now, with its sealed
	// private half; false when the ring is empty.
	CurrentWorkContextKey(ctx context.Context) (WorkContextRingKey, bool, error)
	// ChangeWorkContextKeyring runs change as one transaction, one at a time
	// across every process of the host: it is given the store's clock and
	// every key the ring ever held, retired ones included, and answers the
	// keys to write (new ones, and held ones whose state changed). A key id
	// already held is only ever written for the key material it names.
	ChangeWorkContextKeyring(ctx context.Context, change func(now time.Time, ring []WorkContextRingKey) ([]WorkContextRingKey, error)) error
}

// WorkContextKeyCustody is how this host keeps the ring's keys: what seals
// the private half of a key version the rotation creates, and the overlap of
// a rotation.
type WorkContextKeyCustody struct {
	// Cipher seals a new key version's private half and opens it again: the
	// key service. Nil creates no version: every publication is refused.
	Cipher SecretCipher
	// Prepublication is how long a next key is published before it may
	// sign. A host sets it to at least the longest interval at which any
	// verifier of its capabilities refreshes Keys; zero only where every
	// verifier reads Keys live.
	Prepublication time.Duration
	// Retention is how long a replaced key stays published before it is
	// retired: at least the longest capability lifetime plus the clock
	// allowance.
	Retention time.Duration
}

// WorkContextKeyEvent is one step a rotation took and the key it took it on.
type WorkContextKeyEvent = authority.RotationEvent

// workContextSigner is the key this process signs with.
type workContextSigner struct {
	id  string
	key ed25519.PrivateKey
}

// workContextKeyring is this process's view of the ring.
type workContextKeyring struct {
	store   WorkContextKeyringStore // nil: one key, never rotated
	custody WorkContextKeyCustody
	// delivered is the key the key service delivered at start.
	delivered workContextSigner

	// following makes one follow at a time, so the key the process signs
	// with never moves backwards between two that raced.
	following sync.Mutex
	signing   atomic.Pointer[workContextSigner]
	// coreSigns is the id of the key the authority core was last told to
	// sign with.
	coreSigns atomic.Pointer[string]
	// opened are the ring keys this process has opened, by id. A key id
	// names one key for ever, so an opened key is never opened again.
	mu     sync.Mutex
	opened map[string]ed25519.PrivateKey
}

// SetWorkContextKeyCustody states how this host keeps its ring's keys. Boot
// wiring: before the authority core is configured.
func (s *Service) SetWorkContextKeyCustody(custody WorkContextKeyCustody) {
	state := s.authorityCoreState()
	state.mu.Lock()
	defer state.mu.Unlock()
	state.keyCustody = custody
}

func (s *Service) workContextKeyring() *workContextKeyring {
	state := s.authorityCoreState()
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.keys
}

// workContextKeyID is the id of a key version this host creates: the first
// eight bytes of SHA-256 over the public key, as the host names its signing
// key (ed25519minter), so an id is a function of the key it names.
func workContextKeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

// OpenWorkContextKeyring opens this process's view of the ring, with the key
// the key service delivered at start, and answers the key that signs now.
//
// Over an empty ring that key becomes the ring's first, current at once.
// Over a ring that holds it, it must be the key the ring holds under that
// id. Over a ring that does not hold it:
//
//   - when the key that signs is itself one the key service delivered, the
//     key service's key was replaced outside the ring's procedure (the
//     identity key's own runbook, or a local run whose key is a start's
//     own). No process can sign with the replaced one again, so the
//     delivered key signs from now and the replaced one stays published as
//     previous, for what it signed, until it is retired;
//   - when the key that signs is one a rotation created, the delivered key
//     is not a Work Context key and the ring is unchanged.
func (s *Service) OpenWorkContextKeyring(ctx context.Context, keyID string, key ed25519.PrivateKey) error {
	if strings.TrimSpace(keyID) == "" || len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: a key id and an Ed25519 signing key are required", ErrWorkContextKeyringUnavailable)
	}
	public, _ := key.Public().(ed25519.PublicKey)
	state := s.authorityCoreState()
	state.mu.RLock()
	custody := state.keyCustody
	state.mu.RUnlock()
	ring := &workContextKeyring{custody: custody, delivered: workContextSigner{id: keyID, key: key}, opened: map[string]ed25519.PrivateKey{}}
	ring.store, _ = s.store.(WorkContextKeyringStore)
	if ring.store == nil {
		ring.signing.Store(&ring.delivered)
	} else {
		var replaced string
		err := ring.store.ChangeWorkContextKeyring(ctx, func(now time.Time, held []WorkContextRingKey) ([]WorkContextRingKey, error) {
			replaced = ""
			delivered := WorkContextRingKey{ID: keyID, State: authority.KeyCurrent, Algorithm: workcontext.Algorithm, Public: public, Since: now}
			if len(held) == 0 {
				return []WorkContextRingKey{delivered}, nil
			}
			if i := slices.IndexFunc(held, func(k WorkContextRingKey) bool { return k.ID == keyID }); i >= 0 {
				if held[i].Algorithm != workcontext.Algorithm || !bytes.Equal(held[i].Public, public) {
					return nil, fmt.Errorf("the key service delivered key %s with other key material than the ring holds under that id; a key id names one key for ever", keyID)
				}
				return nil, nil
			}
			i := slices.IndexFunc(held, func(k WorkContextRingKey) bool { return k.State == authority.KeyCurrent })
			if i < 0 {
				return nil, errors.New("the ring holds keys and none is current")
			}
			if held[i].Sealed != "" {
				return nil, nil
			}
			replaced = held[i].ID
			was := held[i]
			was.State, was.Since = authority.KeyPrevious, now
			return []WorkContextRingKey{was, delivered}, nil
		})
		if err != nil {
			return fmt.Errorf("open the Work Context key ring: %w", err)
		}
		if replaced != "" {
			wool.Get(ctx).In("OpenWorkContextKeyring").Warn(
				"the key service delivered a signing key the Work Context ring never published, in place of the one that signed: it signs from now, and the replaced key stays published as previous until it is retired",
				wool.Field("key", keyID), wool.Field("replaced", replaced))
		}
		if _, err := ring.follow(ctx); err != nil {
			return fmt.Errorf("open the Work Context key ring: %w", err)
		}
	}
	state.mu.Lock()
	state.keys = ring
	state.mu.Unlock()
	return nil
}

// follow reads the key that signs now from the store and makes it the one
// this process signs with, answering it.
func (k *workContextKeyring) follow(ctx context.Context) (*workContextSigner, error) {
	if k.store == nil {
		return k.signing.Load(), nil
	}
	k.following.Lock()
	defer k.following.Unlock()
	current, held, err := k.store.CurrentWorkContextKey(ctx)
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, errors.New("the ring holds no current key")
	}
	if signing := k.signing.Load(); signing != nil && signing.id == current.ID {
		return signing, nil
	}
	key, err := k.open(ctx, current)
	if err != nil {
		return nil, err
	}
	signer := &workContextSigner{id: current.ID, key: key}
	k.signing.Store(signer)
	return signer, nil
}

// open is the private half of a ring key: the delivered key itself, or the
// sealed half opened by the key service.
func (k *workContextKeyring) open(ctx context.Context, held WorkContextRingKey) (ed25519.PrivateKey, error) {
	if held.Algorithm != workcontext.Algorithm {
		return nil, fmt.Errorf("key %s is of suite %q, which this host does not sign with", held.ID, held.Algorithm)
	}
	matches := func(key ed25519.PrivateKey) bool {
		public, _ := key.Public().(ed25519.PublicKey)
		return bytes.Equal(public, held.Public)
	}
	if held.Sealed == "" {
		if held.ID != k.delivered.id || !matches(k.delivered.key) {
			return nil, fmt.Errorf("%w: key %s is one a key service delivered, and the key service delivered this process key %s", ErrWorkContextKeyNotHeld, held.ID, k.delivered.id)
		}
		return k.delivered.key, nil
	}
	k.mu.Lock()
	key, ok := k.opened[held.ID]
	k.mu.Unlock()
	if ok && matches(key) {
		return key, nil
	}
	if k.custody.Cipher == nil {
		return nil, fmt.Errorf("%w: key %s is sealed and no key service is wired to open it", ErrWorkContextKeyNotHeld, held.ID)
	}
	encoded, err := k.custody.Cipher.DecryptSecret(ctx, WorkContextSigningKeyPurpose(held.ID), held.Sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: open key %s: %w", ErrWorkContextKeyNotHeld, held.ID, err)
	}
	seed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: key %s opens to no Ed25519 seed", ErrWorkContextKeyNotHeld, held.ID)
	}
	key = ed25519.NewKeyFromSeed(seed)
	if !matches(key) {
		return nil, fmt.Errorf("%w: the sealed half of key %s is not the key the ring published under that id", ErrWorkContextKeyNotHeld, held.ID)
	}
	k.mu.Lock()
	k.opened[held.ID] = key
	k.mu.Unlock()
	return key, nil
}

// newVersion creates a key version and seals its private half: a key
// service round trip, so never inside the ring's transaction.
func (k *workContextKeyring) newVersion(ctx context.Context) (WorkContextRingKey, ed25519.PrivateKey, error) {
	if k.custody.Cipher == nil {
		return WorkContextRingKey{}, nil, fmt.Errorf("%w: no key service is wired to seal a new key version", ErrWorkContextKeyringUnavailable)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return WorkContextRingKey{}, nil, err
	}
	id := workContextKeyID(public)
	sealed, err := k.custody.Cipher.EncryptSecret(ctx, WorkContextSigningKeyPurpose(id), base64.StdEncoding.EncodeToString(key.Seed()))
	if err != nil {
		return WorkContextRingKey{}, nil, fmt.Errorf("seal key version %s: %w", id, err)
	}
	return WorkContextRingKey{ID: id, Algorithm: workcontext.Algorithm, Public: public, Sealed: sealed}, key, nil
}

// publicHalf is a ring key as the core's ring holds it inside a step: its
// public half alone. No step signs.
type publicHalf struct{ public crypto.PublicKey }

func (p publicHalf) Public() crypto.PublicKey { return p.public }

func (publicHalf) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("a rotation step signs nothing")
}

// errVersionNeeded is a step that found it must publish a key version and
// was given none: the step is taken again with one.
var errVersionNeeded = errors.New("a key version is needed")

// preparedVersion hands the core's rotation the version created before the
// step's transaction began.
type preparedVersion struct{ version *WorkContextRingKey }

func (p preparedVersion) NewVersion(context.Context) (authority.SigningKey, error) {
	if p.version == nil {
		return authority.SigningKey{}, errVersionNeeded
	}
	return authority.SigningKey{ID: p.version.ID, Signer: publicHalf{ed25519.PublicKey(p.version.Public)}}, nil
}

// step takes one step on the ring, in one transaction of the store: the rows
// are read into the core's ring (authority.RestoreKeyring over its own
// record), take is run on it, and what it changed is written back. take is
// given the version created for this step, nil when none was; a take that
// answers errVersionNeeded is run again, in a new transaction, with one.
func (k *workContextKeyring) step(ctx context.Context, take func(ring *authority.Keyring, version *WorkContextRingKey) error) error {
	if k == nil || k.store == nil {
		return fmt.Errorf("%w: this host's store keeps no key ring, so its one key is never rotated", ErrWorkContextKeyringUnavailable)
	}
	var version *WorkContextRingKey
	for {
		err := k.store.ChangeWorkContextKeyring(ctx, func(now time.Time, held []WorkContextRingKey) ([]WorkContextRingKey, error) {
			ring, err := k.restore(now, held)
			if err != nil {
				return nil, err
			}
			if err := take(ring, version); err != nil {
				return nil, err
			}
			return changed(now, held, ring, version), nil
		})
		if !errors.Is(err, errVersionNeeded) || version != nil {
			return err
		}
		created, key, err := k.newVersion(ctx)
		if err != nil {
			return err
		}
		k.mu.Lock()
		k.opened[created.ID] = key
		k.mu.Unlock()
		version = &created
	}
}

// restore is the core's ring over the rows the store holds.
func (k *workContextKeyring) restore(now time.Time, held []WorkContextRingKey) (*authority.Keyring, error) {
	record := authority.KeyringRecord{Keys: map[string]authority.KeyRecord{}}
	var listed authority.KeyVersions
	for _, key := range held {
		if key.State == WorkContextKeyRetired {
			record.Retired = append(record.Retired, key.ID)
			continue
		}
		public, err := workcontext.ParseVerificationKey(key.Algorithm, key.Public)
		if err != nil {
			return nil, fmt.Errorf("ring key %s: %w", key.ID, err)
		}
		record.Keys[key.ID] = authority.KeyRecord{State: key.State, Since: key.Since}
		signing := authority.SigningKey{ID: key.ID, Signer: publicHalf{public}}
		switch key.State {
		case authority.KeyCurrent:
			listed.Current = signing
		case authority.KeyNext:
			listed.Next = &signing
		case authority.KeyPrevious:
			listed.Previous = append(listed.Previous, signing)
		default:
			return nil, fmt.Errorf("ring key %s is in no state a ring knows (%q)", key.ID, key.State)
		}
	}
	if listed.Current.ID == "" {
		return nil, fmt.Errorf("%w: the ring holds no current key; it is opened by a host start", ErrWorkContextKeyringUnavailable)
	}
	return authority.RestoreKeyring(record, listed, func() time.Time { return now }, k.custody.Prepublication, k.custody.Retention)
}

// changed is the rows to write after a step: every published key that is
// new or whose state moved, and every held key the ring stopped publishing.
func changed(now time.Time, held []WorkContextRingKey, ring *authority.Keyring, version *WorkContextRingKey) []WorkContextRingKey {
	before := map[string]WorkContextRingKey{}
	for _, key := range held {
		before[key.ID] = key
	}
	var out []WorkContextRingKey
	published := map[string]bool{}
	for _, key := range ring.Published() {
		published[key.ID] = true
		was, known := before[key.ID]
		switch {
		case known && was.State == key.State:
		case known:
			was.State, was.Since = key.State, key.Since
			out = append(out, was)
		default:
			row := WorkContextRingKey{ID: key.ID, State: key.State, Algorithm: key.Algorithm, Public: key.Public, Since: key.Since}
			if version != nil && version.ID == key.ID {
				row.Sealed = version.Sealed
			}
			out = append(out, row)
		}
	}
	for _, was := range held {
		if was.State != WorkContextKeyRetired && !published[was.ID] {
			was.State, was.Since, was.Sealed = WorkContextKeyRetired, now, ""
			out = append(out, was)
		}
	}
	return out
}

// WorkContextSigningKey is the key this process signs Work Contexts with
// now: the ring's current key as this process last followed it.
func (s *Service) WorkContextSigningKey() (string, ed25519.PrivateKey, error) {
	ring := s.workContextKeyring()
	if ring == nil {
		return "", nil, fmt.Errorf("%w: it is not open", ErrWorkContextKeyringUnavailable)
	}
	signing := ring.signing.Load()
	if signing == nil {
		return "", nil, fmt.Errorf("%w: it is not open", ErrWorkContextKeyringUnavailable)
	}
	return signing.id, signing.key, nil
}

// PublishedWorkContextKeys are the keys Keys publishes: next, current and
// previous, read live.
func (s *Service) PublishedWorkContextKeys(ctx context.Context) ([]WorkContextRingKey, error) {
	ring := s.workContextKeyring()
	if ring == nil {
		return nil, fmt.Errorf("%w: it is not open", ErrWorkContextKeyringUnavailable)
	}
	return ring.published(ctx)
}

func (k *workContextKeyring) published(ctx context.Context) ([]WorkContextRingKey, error) {
	if k.store == nil {
		public, _ := k.delivered.key.Public().(ed25519.PublicKey)
		return []WorkContextRingKey{{ID: k.delivered.id, State: authority.KeyCurrent, Algorithm: workcontext.Algorithm, Public: public}}, nil
	}
	keys, err := k.store.PublishedWorkContextKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the published Work Context keys: %w", err)
	}
	if len(keys) == 0 {
		return nil, errors.New("read the published Work Context keys: the ring publishes none")
	}
	return keys, nil
}

// VerificationKeys are the published keys by id, read live at every
// verification (authority.VerificationKeySource): a withdrawn key verifies
// nothing from the next check, at every process of the host.
func (k *workContextKeyring) VerificationKeys(ctx context.Context) (workcontext.VerificationKeys, error) {
	published, err := k.published(ctx)
	if err != nil {
		return nil, err
	}
	keys := workcontext.VerificationKeys{}
	for _, key := range published {
		public, err := workcontext.ParseVerificationKey(key.Algorithm, key.Public)
		if err != nil {
			return nil, fmt.Errorf("ring key %s: %w", key.ID, err)
		}
		keys[key.ID] = public
	}
	return keys, nil
}

var _ authority.VerificationKeySource = (*workContextKeyring)(nil)

// WorkContextVerificationKeys are the published Ed25519 keys by id, read
// live: what this host's own Work Context service verifies with.
func (s *Service) WorkContextVerificationKeys(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	published, err := s.PublishedWorkContextKeys(ctx)
	if err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, key := range published {
		if key.Algorithm == workcontext.Algorithm && len(key.Public) == ed25519.PublicKeySize {
			keys[key.ID] = ed25519.PublicKey(key.Public)
		}
	}
	return keys, nil
}

// WorkContextKeyringRotates reports whether this host's ring is open over a
// store that keeps it: whether a rotation step can be taken at all.
func (s *Service) WorkContextKeyringRotates() bool {
	ring := s.workContextKeyring()
	return ring != nil && ring.store != nil
}

// FollowWorkContextKeyring makes the ring's current key the one this process
// signs with, when another process (or a step taken here) promoted one. A
// process calls it on a short timer: until it has, it signs with the key it
// followed last, which the ring still publishes as previous.
func (s *Service) FollowWorkContextKeyring(ctx context.Context) error {
	ring := s.workContextKeyring()
	if ring == nil {
		return nil
	}
	signing, err := ring.follow(ctx)
	if err != nil {
		return fmt.Errorf("follow the Work Context key ring: %w", err)
	}
	core, coreErr := s.AuthorityCore()
	if told := ring.coreSigns.Load(); coreErr != nil || (told != nil && *told == signing.id) {
		return nil
	}
	if err := core.UseSigningKey(signing.id, signing.key); err != nil {
		return fmt.Errorf("follow the Work Context key ring: %w", err)
	}
	ring.coreSigns.Store(&signing.id)
	wool.Get(ctx).In("FollowWorkContextKeyring").Info("Work Contexts are signed by another key from now", wool.Field("key", signing.id))
	return nil
}

// PublishNextWorkContextKey creates the next key version and publishes it
// through Keys, signing nothing with it, and answers its id. A ring holds
// one next key.
func (s *Service) PublishNextWorkContextKey(ctx context.Context) (string, error) {
	var id string
	err := s.workContextKeyring().step(ctx, func(ring *authority.Keyring, version *WorkContextRingKey) error {
		if version == nil {
			return errVersionNeeded
		}
		id = version.ID
		return ring.PublishNext(authority.SigningKey{ID: version.ID, Signer: publicHalf{ed25519.PublicKey(version.Public)}})
	})
	if err != nil {
		return "", fmt.Errorf("publish the next Work Context key: %w", err)
	}
	logWorkContextKeyEvents(ctx, []WorkContextKeyEvent{{Step: authority.RotationPublished, KeyID: id}})
	return id, nil
}

// PromoteWorkContextKey makes the published next key the one that signs, and
// the key it replaces previous. It is refused with no next key published,
// and until that key has been published for the custody's prepublication.
func (s *Service) PromoteWorkContextKey(ctx context.Context) error {
	var id string
	err := s.workContextKeyring().step(ctx, func(ring *authority.Keyring, _ *WorkContextRingKey) error {
		if err := ring.Promote(); err != nil {
			return err
		}
		id = ring.Current().ID
		return nil
	})
	if err != nil {
		return fmt.Errorf("promote the next Work Context key: %w", err)
	}
	logWorkContextKeyEvents(ctx, []WorkContextKeyEvent{{Step: authority.RotationPromoted, KeyID: id}})
	return s.FollowWorkContextKeyring(ctx)
}

// WithdrawWorkContextKey stops publishing a previous key at once: every
// capability it signed is refused from this host's next check, at every
// process. The current key is never withdrawn: promote another first.
func (s *Service) WithdrawWorkContextKey(ctx context.Context, keyID string) error {
	err := s.workContextKeyring().step(ctx, func(ring *authority.Keyring, _ *WorkContextRingKey) error {
		return ring.Withdraw(keyID)
	})
	if err != nil {
		return fmt.Errorf("withdraw Work Context key %s: %w", keyID, err)
	}
	logWorkContextKeyEvents(ctx, []WorkContextKeyEvent{{Step: WorkContextKeyWithdrawn, KeyID: keyID}})
	return nil
}

// RotateWorkContextKeys takes every step of a rotation that is due now, as
// the core's procedure orders them (authority.Keyring.Rotate), and answers
// them: a previous key whose retention has passed is retired, a next key
// published for the prepublication is promoted, and when no key is next and
// the current one has signed for period, a version is created and published.
// A period of zero publishes none on its own.
//
// distrusted are the ids of keys that must no longer be believed. One that
// is previous is withdrawn at once; one that is next is dropped; one that
// signs now is rotated away from, whatever the period says (a version is
// published now, promoted once the prepublication has passed), and
// withdrawn by the call that finds it previous. A host calls this on a
// timer, at every process: the steps are serialized by the store, so the
// processes take one step between them.
func (s *Service) RotateWorkContextKeys(ctx context.Context, period time.Duration, distrusted []string) ([]WorkContextKeyEvent, error) {
	if period <= 0 {
		// The core's procedure names a period; a host that rotates on no
		// schedule still retires and promotes what is due.
		period = math.MaxInt64
	}
	var events []WorkContextKeyEvent
	err := s.workContextKeyring().step(ctx, func(ring *authority.Keyring, version *WorkContextRingKey) error {
		events = nil
		taken, err := ring.Rotate(ctx, preparedVersion{version}, period)
		events = append(events, taken...)
		if err != nil {
			return err
		}
		for _, key := range ring.Published() {
			if !slices.Contains(distrusted, key.ID) {
				continue
			}
			switch key.State {
			case authority.KeyPrevious:
				if err := ring.Withdraw(key.ID); err != nil {
					return err
				}
				events = append(events, WorkContextKeyEvent{Step: WorkContextKeyWithdrawn, KeyID: key.ID})
			case authority.KeyNext:
				ring.DropNext()
				events = append(events, WorkContextKeyEvent{Step: WorkContextKeyDropped, KeyID: key.ID})
			case authority.KeyCurrent:
				if slices.ContainsFunc(ring.Published(), func(k authority.PublishedKey) bool { return k.State == authority.KeyNext }) {
					continue
				}
				published, err := preparedVersion{version}.NewVersion(ctx)
				if err != nil {
					return err
				}
				if err := ring.PublishNext(published); err != nil {
					return err
				}
				events = append(events, WorkContextKeyEvent{Step: authority.RotationPublished, KeyID: published.ID})
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rotate the Work Context keys: %w", err)
	}
	logWorkContextKeyEvents(ctx, events)
	return events, s.FollowWorkContextKeyring(ctx)
}

func logWorkContextKeyEvents(ctx context.Context, events []WorkContextKeyEvent) {
	for _, event := range events {
		wool.Get(ctx).In("WorkContextKeyring").Info("Work Context key ring step", wool.Field("step", string(event.Step)), wool.Field("key", event.KeyID))
	}
}
