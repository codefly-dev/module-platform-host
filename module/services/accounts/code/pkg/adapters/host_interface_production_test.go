package adapters

// The production profile of the shared conformance suite
// (conformance.RunProduction): what a host that serves real people adds. It
// is claimed in TestMain and run once
// (TestAccountsPassesTheProductionProfile, host_interface_composed_test.go), as one fixture
// (conformance.ProductionCase) over one host: the restartable host of
// host_interface_production_restart_test.go, the only harness of this package
// that stops accounts and starts it again over its store. Its three parts
// each drive the real thing behind the interfaces:
//
//   - Keys: the Work Context key ring's rotation, by the steps the rotation's
//     timer takes, on the ring in Postgres (here);
//   - Restart: a restart of the host over its store, an operator's uninstall,
//     a single-use capability, a second start beside the first
//     (host_interface_production_restart_test.go);
//   - Groups: a team fed by an identity-provider group, changed at a fake
//     OpenID Connect provider and learned at the person's next sign-in
//     (host_interface_production_groups_test.go).
//
// Every hook acts on the start that serves when it is called
// (restartableHost.process): the rotation runs first and four cases restart
// the host after it, so nothing here holds a service, a core or a connection
// of an earlier start. Two things outlive a start because they are not the
// host's: the key service that seals the ring's key versions
// (productionKeyCustody) and the identity provider.
//
// The second-process case has two forms, and this host names the one that is
// true of it: accounts is served by replicas over one store, so a second
// start is not refused, and the suite is handed that second process
// (Restart.Replica) and holds each to what was changed through the other.
// This host's own test of two processes (host_interface_two_processes_test.go)
// holds more of the same.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/business"
	"accounts/pkg/keyservice"
)

// productionCase is the production profile's fixture over the restartable
// host. Every hook reads h.process() when it is called.
func productionCase(t *testing.T, ctx context.Context, h *restartableHost) conformance.ProductionCase {
	t.Helper()
	host := h.hostFixture()
	restart := h.restartCase(host.ViewerToken)
	restart.SeededToken, restart.SeededTarget, restart.SeededRole = restartSeededToken, restartSeededTarget, restartSeededRole
	// Accounts is served by replicas over one store, so the case's replica
	// form is the one it names: a second operating-system process of the host
	// (host_interface_replica_process_test.go), started over the same store,
	// key service and configuration while the first serves. The bound it
	// declares on the ring is this host's own: a process reads which key
	// signs on a timer (replicaKeyFollowInterval, accounts' own interval), so
	// a change made just after one read is learned at the next, an interval
	// later, plus the read itself.
	//
	// The suite asks for a replica twice: once while the first serves, and
	// once more after the first was stopped, for a process that was not there
	// to read what the second changed. Each ask starts another
	// operating-system process over the same store and answers a connection
	// to that process, so the third is as far from the second's memory as
	// the second is from the first's.
	restart.SecondProcess = nil
	restart.Replica = func(t *testing.T) grpc.ClientConnInterface { return h.startReplica(t).conn }
	restart.ReplicaKeysWithin = replicaKeyFollowInterval + 2*time.Second
	// The case ends by stopping the process that serves here, the first, and
	// asking the second alone (stopFirst); the cases after it are served by
	// a start made again in this process (connect).
	restart.StopFirst = h.stopFirst
	groups, _ := productionGroupsCase(t, ctx, func() *business.Service { return h.process().svc })
	return conformance.ProductionCase{
		Connect:     h.connect,
		Descriptors: registeredDescriptors(t),
		Host:        host,
		Keys:        productionKeyRotation(func() *business.Service { return h.process().svc }),
		Restart:     restart,
		Groups:      groups,
	}
}

// productionKeyRotation drives the host's Work Context key ring through one
// rotation by the host's own procedure: the three steps are the ones the
// rotation's timer takes (business.Service.RotateWorkContextKeys runs the
// same steps on the same ring, in the same serialized transaction of the
// store), called one at a time, as the suite orders them, on the service of
// the start serving now.
func productionKeyRotation(current func() *business.Service) *conformance.KeyRotationCase {
	return &conformance.KeyRotationCase{
		PublishNext: func(ctx context.Context) (string, error) { return current().PublishNextWorkContextKey(ctx) },
		Promote:     func(ctx context.Context) error { return current().PromoteWorkContextKey(ctx) },
		Withdraw:    func(ctx context.Context, keyID string) error { return current().WithdrawWorkContextKey(ctx, keyID) },
	}
}

// productionKeyCustody is how the harness's host keeps its ring's keys. The
// overlap is the one a host states whose every verifier reads Keys live (the
// suite reads Keys at each step and promotes at once), and the suite
// withdraws the replaced key itself rather than waiting for a retention. The
// key service that seals each new version's private half is a cipher in this
// process, at the seam production binds Vault Transit or the cell's cloud key
// service at (keyservice.Sealer): the harness boots neither. key is that key
// service's AES-256 key: every start and every process of one host is handed
// the same one.
func productionKeyCustody(t *testing.T, key []byte) business.WorkContextKeyCustody {
	t.Helper()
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
