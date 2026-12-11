package adapters

// What this host adds to enforcement beyond the suite, over its own store and
// handlers: Check answers the claims of the capabilities its core signed.
// What a restarted host serves of a module it no longer lists in-process is
// held on a host of its own, which really restarts
// (host_interface_unlisted_module_test.go).

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
)

// enforcementHarness is what testHostEnforcement builds on: the harness's
// host, the key its core signs with, an administrator of records signed in,
// and the workload credential of records.
type enforcementHarness struct {
	conn              grpc.ClientConnInterface
	svc               *business.Service
	key               ed25519.PrivateKey
	alex              context.Context
	recordsCredential string
}

// testHostCheckAnswersClaims holds Check to the claims of two capabilities
// the core signed: a person's own, and a hop made on it through a binding,
// which carries an actor chain, granted scopes and an operation binding.
func testHostCheckAnswersClaims(t *testing.T, ctx context.Context, h enforcementHarness) {
	client := authorityv1.NewAuthorityServiceClient(h.conn)
	own, err := client.Issue(h.alex, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	require.NoError(t, err)
	hop, err := client.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: own.GetToken()},
		Actor: &authorityv1.WorkloadCredential{Credential: h.recordsCredential}, OperationBindingId: "model", Audience: "model"})
	require.NoError(t, err)
	require.NotEmpty(t, hop.GetContext().GetActorChain(), "the hop carries its actor chain")
	testCheckAnswersTheTokensClaims(t, ctx, client, map[string]struct{ Token, Audience, Method string }{
		"a person's own capability": {Token: own.GetToken(), Audience: "records"},
		"a hop through a binding":   {Token: hop.GetToken(), Audience: "model"},
	})
}
