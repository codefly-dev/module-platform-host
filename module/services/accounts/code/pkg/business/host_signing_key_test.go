//go:build !pure

package business_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// hostSigningKey is the signing key this package's host is delivered: one
// key for the store's whole life, under the id production derives from it,
// as a key service delivers it at every start. The Work Context key ring is
// the host's, one per store (migration 88), and a key id names one key for
// ever, so a test that starts a host starts it with this key.
func hostSigningKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	key, err := deliveredSigningKey()
	require.NoError(t, err)
	public, _ := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:8]), key
}

var deliveredSigningKey = sync.OnceValues(func() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
})
