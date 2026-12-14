package adapters

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"maps"
	"testing"

	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"

	accountsauth "accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

// ringFake is the host's key ring as the Work Context service reads it: the
// key that signs now and the keys published.
type ringFake struct {
	signs     string
	keys      map[string]ed25519.PrivateKey
	published map[string]bool
	unread    error
}

func (r *ringFake) add(t *testing.T, id string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	r.keys[id], r.published[id] = key, true
}

func (r *ringFake) WorkContextSigningKey() (string, ed25519.PrivateKey, error) {
	return r.signs, r.keys[r.signs], nil
}

func (r *ringFake) WorkContextVerificationKeys(context.Context) (map[string]ed25519.PublicKey, error) {
	if r.unread != nil {
		return nil, r.unread
	}
	out := map[string]ed25519.PublicKey{}
	for id := range r.published {
		out[id], _ = r.keys[id].Public().(ed25519.PublicKey)
	}
	return out, nil
}

// The Work Context service signs and verifies with the host's key ring, as
// the authority core does: what it mints is signed by the key that signs
// now, what the previous key signed is verified and read back while that key
// is published, and what a key no longer published signed is refused by
// both. Keys publishes the ring. A ring that cannot be read verifies nothing.
func TestTheWorkContextServiceSignsAndVerifiesWithTheKeyRing(t *testing.T) {
	previous := service
	svc, err := business.NewService(renewMembershipStore{})
	require.NoError(t, err)
	service = svc
	declareTestAudiences(svc)
	t.Cleanup(func() { service = previous })

	seals := newSealAnswersFake(12)
	server := newCoreTestServer(t, &workContextAuthorityFake{facts: &business.WorkContextAuthorityFacts{OrganizationRevision: 12}}, seals)
	ring := &ringFake{keys: map[string]ed25519.PrivateKey{}, published: map[string]bool{}}
	ring.add(t, "first")
	ring.signs = "first"
	server.ring = ring
	ctx := accountsauth.WithVerifiedSessionIDString(
		stampVerifiedIdentity(context.Background(), renewActorID, renewOrgID, accountsauth.Assurance{}), "019f6bf7-2222-7222-8222-222222222277")
	mint := func() string {
		t.Helper()
		issued, err := server.StartTask(ctx, &gen.StartTaskWorkContextRequest{
			OrgId: renewOrgID, TaskId: renewTaskID, Audience: "documents", TtlSeconds: 300,
			AuthorityScopes: []*gen.WorkContextScope{{ResourceKind: "documents", Actions: []string{"read"}}},
		})
		require.NoError(t, err)
		return issued.GetToken()
	}
	signedBy := func(token string) string {
		t.Helper()
		decoded, err := workcontext.Decode(token)
		require.NoError(t, err)
		return decoded.Context().GetKeyId()
	}
	publishes := func() []string {
		t.Helper()
		keys, err := server.publishedKeys(ctx)
		require.NoError(t, err)
		var ids []string
		for _, key := range keys {
			require.Equal(t, workContextKeyPurpose, key.GetPurpose())
			ids = append(ids, key.GetKeyId())
		}
		return ids
	}

	before := mint()
	require.Equal(t, "first", signedBy(before), "the ring's key signs, not the key the server was configured with")
	require.Equal(t, []string{"first"}, publishes())

	// Published as next: it signs nothing, and Keys publishes it.
	ring.add(t, "second")
	require.Equal(t, "first", signedBy(mint()))
	require.Equal(t, []string{"first", "second"}, publishes())

	// Promoted: it signs, and what the previous key signed is verified and
	// read back through the overlap.
	ring.signs = "second"
	after := mint()
	require.Equal(t, "second", signedBy(after))
	for _, token := range []string{before, after} {
		_, err := server.verifyIssued(ctx, token)
		require.NoError(t, err, "a capability key %s signed is verified while that key is published", signedBy(token))
		_, err = server.readBack(ctx, token)
		require.NoError(t, err, "a capability key %s signed is read back while that key is published", signedBy(token))
		_, err = server.readBackFor(ctx, token, "documents")
		require.NoError(t, err)
	}

	// Withdrawn: what it signed is refused by every path, and the current
	// key's is untouched.
	delete(ring.published, "first")
	require.Equal(t, []string{"second"}, publishes())
	_, err = server.verifyIssued(ctx, before)
	require.ErrorIs(t, err, workcontext.ErrInvalid)
	require.ErrorContains(t, err, `no verification key "first"`)
	_, err = server.readBack(ctx, before)
	require.ErrorIs(t, err, workcontext.ErrInvalid)
	require.ErrorContains(t, err, `no verification key "first"`)
	_, err = server.readBackFor(ctx, before, "documents")
	require.ErrorIs(t, err, workcontext.ErrInvalid)
	_, err = server.verifyIssued(ctx, after)
	require.NoError(t, err)
	_, err = server.readBack(ctx, after)
	require.NoError(t, err)

	// A ring that cannot be read: nothing is verified, and the failure is
	// the read's, never an unknown key.
	ring.unread = errors.New("the store did not answer")
	_, err = server.verifyIssued(ctx, after)
	require.ErrorContains(t, err, "the Work Context verification keys could not be read")
	_, err = server.readBack(ctx, after)
	require.ErrorContains(t, err, "the Work Context verification keys could not be read")
	_, err = server.publishedKeys(ctx)
	require.ErrorContains(t, err, "the Work Context verification keys could not be read")
	require.Len(t, maps.Collect(maps.All(ring.keys)), 2)
}
