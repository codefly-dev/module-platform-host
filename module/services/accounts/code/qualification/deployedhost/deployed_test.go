//go:build deployedhost

// Package deployedhost runs selected shared Authority cases as a network
// client of an already deployed, disposable dev-admin Host. It never starts
// Accounts, provisions a cluster, or claims a full conformance profile.
package deployedhost

import (
	"context"
	"flag"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	devvalidator "accounts/pkg/auth/dev"
	session "accounts/pkg/gen/host/session/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	carrier "github.com/codefly-dev/sdk-go/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func deployedConnection(t *testing.T) *grpc.ClientConn {
	t.Helper()
	host, port := os.Getenv("ACCOUNTS_SERVICE_HOST"), os.Getenv("ACCOUNTS_SERVICE_PORT_CONNECT_PORT")
	if host == "" || port == "" {
		t.Fatal("run in a disposable local mesh pod with the Accounts Service links")
	}
	conn, err := grpc.NewClient(net.JoinHostPort(host, port), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

var expectMeshDenial = flag.Bool("expect-mesh-denial", false, "require the temporary inbound Istio policy to reject every datasource RPC")

var awaitPolicy = flag.Bool("await-policy", false, "wait for Envoy to switch between the two expected refusals")

// Empty protobuf messages and an invalid credential cannot perform an
// operation. Require the precise refusal from the layer under test.
func TestDeployedDatasource(t *testing.T) {
	conn := deployedConnection(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, carrier.HeaderName, "invalid-fixture-credential")
	for _, method := range []string{
		gen.DatasourceService_ListSourceOperations_FullMethodName,
		gen.DatasourceService_InvokeSourceOperation_FullMethodName,
		gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName,
	} {
		t.Run(strings.TrimPrefix(method, "/"), func(t *testing.T) {
			for {
				err := conn.Invoke(ctx, method, &emptypb.Empty{}, &emptypb.Empty{})
				if err == nil {
					t.Fatal("invalid credential was accepted")
				}
				result := status.Convert(err)
				mesh := result.Code() == codes.PermissionDenied && result.Message() == "RBAC: access denied"
				accounts := result.Code() == codes.Unauthenticated && strings.HasPrefix(result.Message(), "invalid source Work Context:")
				if !mesh && !accounts {
					t.Fatalf("unexpected refusal: %v", result)
				}
				if mesh == *expectMeshDenial {
					return
				}
				// Each Envoy worker can still have the preceding policy.
				// Only that exact refusal is tolerable during a transition.
				if !*awaitPolicy {
					t.Fatalf("expected Istio denial=%t, got %v", *expectMeshDenial, result)
				}
				select {
				case <-ctx.Done():
					t.Fatalf("policy did not converge: %v", result)
				case <-time.After(250 * time.Millisecond):
				}
			}
		})
	}
}

func TestDeployedHost(t *testing.T) {
	if !strings.Contains(flag.Lookup("test.run").Value.String(), "/") {
		t.Fatal("select the deployed fixture cases with -test.run (see README)")
	}
	descriptors, err := os.ReadFile("contract.binpb")
	if err != nil {
		t.Fatal(err)
	}
	// The mesh handles mTLS for the service's h2c Connect port.
	conn := deployedConnection(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	list, err := session.NewSessionServiceClient(conn).ListFixturePeople(ctx, &session.ListFixturePeopleRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// Check the live allowlist before signing in or changing mesh policy.
	expected, err := devvalidator.New("dev-admin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tokens := make([]string, 0, len(list.People))
	for _, person := range list.People {
		tokens = append(tokens, person.GetFixtureToken())
	}
	if !slices.Equal(tokens, expected.FixtureTokens()) {
		t.Fatal("deployed fixture roster differs from dev-admin")
	}
	f := conformance.Fixture{Audience: "saas-datasource", ReadKind: "datasource.sources"}
	for _, p := range list.People {
		if p.OrganizationId != "" && slices.Contains(p.Roles, "member") {
			f.Organization, f.ViewerToken = p.OrganizationId, p.FixtureToken
			break
		}
	}
	for _, p := range list.People {
		if p.OrganizationId == f.Organization && (slices.Contains(p.Roles, "admin") || slices.Contains(p.Roles, "owner")) {
			f.AdminToken = p.FixtureToken
			break
		}
	}
	if f.ViewerToken == "" || f.AdminToken == "" || f.ViewerToken == f.AdminToken {
		t.Fatal("the deployment must expose a member and an administrator in the same fixture organization")
	}
	conformance.Run(t, conn, descriptors, f)
}
