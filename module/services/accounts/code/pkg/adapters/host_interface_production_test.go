//go:build !pure

package adapters

// The production profile of the shared conformance suite
// (conformance.RunProduction): what a host that serves real people adds. Its
// fixture is three hooks, each driving the real thing behind the interfaces:
// the key ring's rotation (here), a restart of the process over its store,
// and an identity provider changing a group. Each is one part of the same
// conformance.ProductionCase.
//
// OPEN: the profile is not claimed in TestMain until all three parts are
// filled, because a case whose hook is missing fails by name. Until then the
// parts that are filled run when asked for by name:
//
//	ACCOUNTS_CONFORMANCE_PRODUCTION=1 go test ./pkg/adapters \
//	  -run 'TestAccountsPassesTheHostInterfaceConformanceSuite/a_key_rotation_overlaps'
//
// which claims the profile for that run and runs RunProduction's rotation
// case alone. A run asked for this way without -run fails on the cases whose
// hooks are not filled, by name, as it should.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"os"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/business"
	"accounts/pkg/keyservice"
)

// productionProfileAsked is whether this run claims the production profile
// ahead of TestMain's claim.
func productionProfileAsked() bool {
	return os.Getenv("ACCOUNTS_CONFORMANCE_PRODUCTION") == "1"
}

// claimedProfiles is the profiles TestMain claims, and production with them
// when this run asks for it.
func claimedProfiles(claimed ...conformance.Profile) []conformance.Profile {
	if productionProfileAsked() {
		return append(claimed, conformance.Production)
	}
	return claimed
}

// productionHarness is what the production cases take of the conformance
// harness: the connection to the host as it serves, the host itself, and the
// fields of the fixture the suite delivers and signs in with.
type productionHarness struct {
	conn grpc.ClientConnInterface
	svc  *business.Service
	host conformance.Fixture
}

// productionCase is the production profile's fixture over this host.
func productionCase(t *testing.T, h productionHarness) conformance.ProductionCase {
	t.Helper()
	return conformance.ProductionCase{
		Connect:     func(*testing.T) grpc.ClientConnInterface { return h.conn },
		Descriptors: registeredDescriptors(t),
		Host:        h.host,
		Keys:        productionKeyRotation(h.svc),
		// OPEN: Restart (a restart of the process over its store, a second
		// process, an operator's uninstall, a single-use capability) and
		// Groups (a team fed by an identity-provider group) are not filled
		// here.
	}
}

// productionKeyRotation drives the host's Work Context key ring through one
// rotation by the host's own procedure: the three steps are the ones the
// rotation's timer takes (business.Service.RotateWorkContextKeys runs the
// same steps on the same ring, in the same serialized transaction of the
// store), called one at a time, as the suite orders them.
func productionKeyRotation(svc *business.Service) *conformance.KeyRotationCase {
	return &conformance.KeyRotationCase{
		PublishNext: svc.PublishNextWorkContextKey,
		Promote:     svc.PromoteWorkContextKey,
		Withdraw:    svc.WithdrawWorkContextKey,
	}
}

// runProductionProfile runs the production profile's cases when this run
// asked for them.
func runProductionProfile(t *testing.T, h productionHarness) {
	t.Helper()
	if !productionProfileAsked() {
		return
	}
	conformance.RunProduction(t, productionCase(t, h))
}

// productionKeyCustody is how the harness's host keeps its ring's keys. The
// overlap is the one a host states whose every verifier reads Keys live (the
// suite reads Keys at each step and promotes at once), and the suite
// withdraws the replaced key itself rather than waiting for a retention. The
// key service that seals each new version's private half is a cipher in this
// process, at the seam production binds Vault Transit or the cell's cloud key
// service at (keyservice.Sealer): the harness boots neither.
func productionKeyCustody(t *testing.T) business.WorkContextKeyCustody {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	sealing, err := keyservice.NewCipher(harnessKeyService{aead: aead}, nil)
	require.NoError(t, err)
	return business.WorkContextKeyCustody{Cipher: sealing}
}

// harnessKeyService seals with one AES-256-GCM key held by the test process,
// the purpose bound as associated data, as a key service binds it.
type harnessKeyService struct{ aead cipher.AEAD }

func (harnessKeyService) Tag() string      { return "conformance-harness" }
func (harnessKeyService) Identity() string { return "conformance-harness" }

func (k harnessKeyService) Accepts(envelope keyservice.Envelope) bool {
	return envelope.Backend == k.Tag()
}

func (k harnessKeyService) Seal(_ context.Context, purpose, plaintext string) (string, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(k.aead.Seal(nonce, nonce, []byte(plaintext), []byte(purpose))), nil
}

func (k harnessKeyService) Open(_ context.Context, purpose, payload string) (string, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(sealed) < k.aead.NonceSize() {
		return "", business.ErrInvalidSecretEnvelope
	}
	plaintext, err := k.aead.Open(nil, sealed[:k.aead.NonceSize()], sealed[k.aead.NonceSize():], []byte(purpose))
	if err != nil {
		return "", business.ErrInvalidSecretEnvelope
	}
	return string(plaintext), nil
}

func (harnessKeyService) MAC(context.Context, string) (string, error) {
	return "", business.ErrInvalidSecretEnvelope
}
