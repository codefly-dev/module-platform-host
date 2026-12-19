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

	"accounts/pkg/auth/dev"
	session "accounts/pkg/gen/host/session/v1"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestDeployedHost(t *testing.T) {
	if !strings.Contains(flag.Lookup("test.run").Value.String(), "/") {
		t.Fatal("select the deployed fixture cases with -test.run (see README)")
	}
	host, port := os.Getenv("ACCOUNTS_SERVICE_HOST"), os.Getenv("ACCOUNTS_SERVICE_PORT_CONNECT_PORT")
	if host == "" || port == "" {
		t.Fatal("run in a disposable local mesh pod with the Accounts Service links")
	}
	descriptors, err := os.ReadFile("contract.binpb")
	if err != nil {
		t.Fatal(err)
	}
	// The mesh handles mTLS for the service's h2c Connect port.
	conn, err := grpc.NewClient(net.JoinHostPort(host, port), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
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
