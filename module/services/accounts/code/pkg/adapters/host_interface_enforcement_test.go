package adapters

// What this host adds to enforcement beyond the suite, over its own store and
// handlers: Check answers the claims of the capabilities its core signed, and
// a module the store holds in-process that a restarted host no longer lists is
// served nothing until it is listed again.

import (
	"context"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// testHostEnforcementAfterARestart rebuilds the core as a restart does, so it
// runs after everything that holds the first.
func testHostEnforcementAfterARestart(t *testing.T, ctx context.Context, h enforcementHarness) {
	client := authorityv1.NewAuthorityServiceClient(h.conn)
	own, err := client.Issue(h.alex, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	require.NoError(t, err)
	t.Run("a module held in-process that a restarted host no longer lists is served nothing until it is listed again", func(t *testing.T) {
		// The suite delivered this module under the in-process profile while
		// the host listed it, and the store holds it so.
		const module, other = "conformance-fresh-listed", "conformance-fresh-declared"
		configured := h.svc.AuthorityEnforcement()
		require.Contains(t, configured.InProcessModules, module)
		require.Empty(t, h.svc.RefusedModules(), "a host that lists every module it holds in-process refuses none")
		restart := func(enforcement business.AuthorityEnforcement) {
			t.Helper()
			h.svc.SetAuthorityEnforcement(enforcement)
			// The reconciliation a start runs may name the module's delivery,
			// which the core now refuses to read; the core is served all the same.
			_ = h.svc.ConfigureAuthorityCore(ctx, "https://accounts.conformance.test", "conformance-1", h.key)
			_, err := h.svc.AuthorityCore()
			require.NoError(t, err)
		}
		t.Cleanup(func() { restart(configured) })
		served := func(audience string) error {
			_, err := client.Check(ctx, &authorityv1.CheckRequest{Token: own.GetToken(), Audience: audience})
			return err
		}
		notServed := func(err error) bool {
			return status.Code(err) == codes.PermissionDenied && strings.Contains(status.Convert(err).Message(), "is not served")
		}
		require.False(t, notServed(served(module)), "listed, the module is asked about as any other: %v", served(module))

		unlisted := configured
		unlisted.InProcessModules = slices.DeleteFunc(slices.Clone(configured.InProcessModules), func(name string) bool { return name == module })
		restart(unlisted)
		require.Equal(t, []string{module}, h.svc.RefusedModules(), "the restarted host names the module it holds in-process and does not list")
		err := served(module)
		require.True(t, notServed(err), "a check at the unlisted module: %v", err)
		require.Contains(t, status.Convert(err).Message(), module)
		_, err = client.Issue(h.alex, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: module})
		require.True(t, notServed(err), "an issue at the unlisted module: %v", err)
		// Which resources a capability covers is not answered at it either:
		// ListResources asks the same module, and an unserved one is told
		// nothing of what anybody holds there.
		_, err = client.ListResources(ctx, &authorityv1.ListResourcesRequest{Token: own.GetToken(), Audience: module, ResourceKind: "example-entries", Action: "read"})
		require.True(t, notServed(err), "a listing at the unlisted module: %v", err)
		// Every other module is served as it was, the listed in-process ones included.
		require.False(t, notServed(served(other)), "%v", served(other))
		require.NoError(t, served("records"))

		restart(configured)
		require.Empty(t, h.svc.RefusedModules(), "listed again, the module is served again")
		require.False(t, notServed(served(module)), "%v", served(module))
		_, err = client.ListResources(ctx, &authorityv1.ListResourcesRequest{Token: own.GetToken(), Audience: module, ResourceKind: "example-entries", Action: "read"})
		require.False(t, notServed(err), "listed again, a listing at the module is the core's to answer: %v", err)
	})
}
