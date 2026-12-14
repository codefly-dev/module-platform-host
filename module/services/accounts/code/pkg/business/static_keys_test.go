package business

import (
	"context"
	"crypto/ed25519"
)

// staticKeys is one fixed key set, for the tests that build an authority core
// of their own over a memory store. The host itself verifies with its key
// ring (work_context_keyring.go).
type staticKeys map[string]ed25519.PublicKey

func (k staticKeys) PublicKeys(context.Context) (map[string]ed25519.PublicKey, error) { return k, nil }
