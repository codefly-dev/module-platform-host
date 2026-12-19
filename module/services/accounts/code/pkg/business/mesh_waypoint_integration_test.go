//go:build !pure && meshproof

package business_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"accounts/pkg/adapters"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	carrier "github.com/codefly-dev/sdk-go/workcontext"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// A bounded log can gain a refusal and lose another in one request.
// Compare timestamped entries so an old refusal cannot satisfy a new probe.
func newMeshEvent(before, after string, fields ...string) bool {
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(before, "\n") {
		seen[line] = true
	}
next:
	for line := range strings.SplitSeq(after, "\n") {
		if seen[line] {
			continue
		}
		for _, field := range fields {
			if !strings.Contains(line, field) {
				continue next
			}
		}
		return true
	}
	return false
}

func loggedDecision(access, id, result string) bool {
	for _, line := range strings.Split(access, "\n") {
		if strings.Contains(line, "decision="+id) && strings.Contains(line, result) {
			return true
		}
	}
	return false
}

func TestMeshLogRollover(t *testing.T) {
	const event = " reader reports policy rejection"
	before := "01:00" + event + "\n01:01 ready"
	require.True(t, newMeshEvent(before, "01:01 ready\n01:02"+event, "reader", "reports", "policy rejection"))
	require.False(t, newMeshEvent(before, before+"\n01:02 reader other policy rejection", "reader", "reports", "policy rejection"))
}

const meshProofHost = "reports.mesh-proof.svc.cluster.local"

func waypointFixture(t *testing.T, authorizer *adapters.MeshAuthorizer, headerName string) (func(string, ...string) string, func(string, string, string) string, func(time.Duration, func() bool), *grpc.Server) {
	t.Helper()
	contextName := os.Getenv("MESH_PROOF_CONTEXT")
	require.True(t, strings.HasPrefix(contextName, "k3d-authz-"))
	kube := func(input string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "kubectl", append([]string{"--context", contextName, "-n", "mesh-proof"}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		require.NoError(t, err, "%s", stderr.String())
		return strings.TrimSpace(string(out))
	}
	api, err := url.Parse(kube("", "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	require.NoError(t, err)
	require.True(t, net.ParseIP(api.Hostname()).IsLoopback())
	require.Equal(t, contextName+"-server-0", kube("", "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"))
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	authv3.RegisterAuthorizationServer(server, authorizer)
	go server.Serve(l)
	t.Cleanup(server.Stop)
	entry := fmt.Sprintf(`apiVersion: networking.istio.io/v1
kind: ServiceEntry
metadata: {name: accounts-check}
spec:
  hosts: [accounts-check.test]
  location: MESH_EXTERNAL
  resolution: DNS
  ports: [{number: 80, name: grpc, protocol: GRPC}]
  endpoints: [{address: host.docker.internal, ports: {grpc: %d}}]
`, l.Addr().(*net.TCPAddr).Port)
	kube(entry, "create", "-f", "-")
	t.Cleanup(func() { kube("", "delete", "serviceentry", "accounts-check", "--ignore-not-found") })
	probe := func(address, path, credential string) string {
		t.Helper()
		var header string
		if credential != "" {
			header = headerName + credential + "\n"
		}
		// Never put credentials in argv, logs, or the Kubernetes exec URL.
		return kube(header, "exec", "-i", "reader", "--", "sh", "-c", `curl -s --max-time 5 -X POST -H @- -H "x-accounts-decision-id: forged" -o /dev/null -w "%{http_code}" "$1" || test $? -ne 0`, "curl", "http://"+address+path)
	}
	// Wait for a refusal actually recorded by Accounts. A 403 on its own
	// could mean the waypoint has no working connection to the provider.
	waitFor := func(timeout time.Duration, condition func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for !condition() {
			require.True(t, time.Now().Before(deadline), "timed out waiting for mesh evidence")
			time.Sleep(500 * time.Millisecond)
		}
	}
	return kube, probe, waitFor, server
}

// TestAccountsWaypoint requires an existing disposable ambient cluster and the
// testdata/mesh fixture. Accounts and its PostgreSQL and Vault run locally.
// Only this test listener is exported to the local container network.
func TestAccountsWaypoint(t *testing.T) {
	alias, org, token, listOnly, revoke := meshReader(t)
	svc, audit := meshAuditService(t)
	kube, probe, waitFor, server := waypointFixture(t, &adapters.MeshAuthorizer{Accounts: svc, Host: meshProofHost, Audience: alias, Methods: []string{meshRead}}, "Authorization: Bearer ")
	before := strings.Count(kube("", "logs", "reports"), "arrival=")
	waitFor(45*time.Second, func() bool {
		require.Equal(t, "403", probe(meshProofHost, meshRead, ""))
		return len(meshRecords(t, "", alias)) > 0
	})
	require.Equal(t, "403", probe(meshProofHost, meshRead, "invalid"))
	require.Equal(t, "403", probe(meshProofHost, meshRead, token+",additional"))
	unsigned := meshRecords(t, "", alias)
	// With valid membership and a valid token, an unavailable audit writer
	// must prevent delivery. Restore just the writer and retry the same call.
	audit.fail.Store(true)
	require.Equal(t, "403", probe(meshProofHost, meshRead, token))
	require.Equal(t, int32(1), audit.blocked.Load())
	require.Empty(t, meshRecords(t, org, alias))
	audit.fail.Store(false)
	require.Equal(t, "200", probe(meshProofHost, meshRead, token))
	records := meshRecords(t, org, alias)
	decision := func(rows map[string]string, outcome string) string {
		t.Helper()
		require.Len(t, rows, 1)
		var id string
		for key, value := range rows {
			require.Equal(t, outcome, value)
			id = key
		}
		require.NotEmpty(t, id)
		return id
	}
	admitted := decision(records, "admitted")
	// Same person, installation, audience and membership. Only the action
	// carried by this valid capability differs.
	require.Equal(t, "403", probe(meshProofHost, meshRead, listOnly))
	records = meshRecords(t, org, alias)
	delete(records, admitted)
	limited := decision(records, "refused")
	require.Equal(t, "403", probe(meshProofHost, "/demo.Reports/Write", token))
	ip := kube("", "get", "pod", "reports", "-o", "jsonpath={.status.podIP}")
	direct := net.JoinHostPort(ip, "8080")
	ztunnel := func() string {
		return kube("", "logs", "-n", "istio-system", "daemonset/ztunnel", "--tail=100", "--timestamps")
	}
	previous := ztunnel()
	require.Equal(t, "000", probe(direct, meshRead, token))
	waitFor(5*time.Second, func() bool {
		return newMeshEvent(previous, ztunnel(), "policy rejection", "dst.hbone_addr="+direct+" ", `/ns/mesh-proof/sa/reader"`)
	})
	revoke()
	require.Equal(t, "403", probe(meshProofHost, meshRead, token))
	records = meshRecords(t, "", alias)
	for id := range unsigned {
		delete(records, id)
	}
	refused := decision(records, "refused")
	waypoint := func() string {
		return kube("", "logs", "deployment/admission", "--timestamps")
	}
	initial := waypoint()
	server.Stop()
	require.Equal(t, "403", probe(meshProofHost, meshRead, token))
	log := kube("", "logs", "reports")
	require.Equal(t, before+1, strings.Count(log, "arrival="))
	require.Contains(t, log, "arrival="+admitted+" token_present=no")
	waitFor(15*time.Second, func() bool {
		access := waypoint()
		return loggedDecision(access, admitted, "status=200 detail=via_upstream") &&
			loggedDecision(access, limited, "status=403 detail=ext_authz_denied") &&
			loggedDecision(access, refused, "status=403 detail=ext_authz_denied") && newMeshEvent(initial, access, "status=403 detail=ext_authz_error")
	})
	t.Log("audit outage blocked a valid call, one backend arrival after recovery, admission, scope refusal and post-removal refusal correlated to Accounts audit")
}

// The destination is an unconditional probe. Exercise the actual Host method
// policy and SDK carrier without relying on any authorization in that probe.
func TestDatasourceWaypoint(t *testing.T) {
	org, _, _, issue, revoke := sourceOperationCaller(t)
	const audience = business.SourceOperationAudience
	const list = gen.DatasourceService_ListSourceOperations_FullMethodName
	const lookup = gen.DatasourceService_LookupInvokeSourceOperation_FullMethodName
	const invoke = business.SourceOperationMethod
	core, err := testService.AuthorityCore()
	require.NoError(t, err)
	policy, err := core.Composed(testCtx, audience)
	require.NoError(t, err)
	methods := []string{list, lookup, invoke}
	require.Len(t, policy.Methods, len(methods))
	for _, method := range methods {
		require.Contains(t, policy.Methods, method)
	}
	kube, probe, waitFor, _ := waypointFixture(t, &adapters.MeshAuthorizer{Accounts: testService, Host: meshProofHost, Audience: audience, Methods: methods}, carrier.HeaderName+": ")
	records := func(org string) []business.AuditEntry {
		rows, _, _, err := testService.QueryAuditLog(testCtx, business.AuditQuery{OrgID: org, PlatformEventsOnly: org == "", EventType: string(business.EventAuthorityMeshDecision), PayloadContains: map[string]any{"audience": audience}, PageSize: 50})
		require.NoError(t, err)
		return rows
	}
	before := strings.Count(kube("", "logs", "reports"), "arrival=")
	initial := len(records(""))
	waitFor(45*time.Second, func() bool {
		require.Equal(t, "403", probe(meshProofHost, list, ""))
		return len(records("")) > initial
	})
	full, err := issue(authority.IssueRequest{Binding: "source"})
	require.NoError(t, err)
	read, err := issue(authority.IssueRequest{Binding: "source", Operation: "lookup"})
	require.NoError(t, err)
	var arrivals []string
	results := map[string]string{}
	seen := map[string]bool{}
	for _, row := range records("") {
		seen[row.ResourceID] = true
	}
	check := func(path, credential, want string) {
		t.Helper()
		require.Equal(t, want, probe(meshProofHost, path, credential), path)
		var fresh []business.AuditEntry
		for _, row := range append(records(org), records("")...) {
			if !seen[row.ResourceID] {
				fresh = append(fresh, row)
			}
		}
		require.Len(t, fresh, 1)
		row := fresh[0]
		seen[row.ResourceID] = true
		require.Equal(t, path, row.Payload["method"])
		require.Equal(t, row.ResourceID, row.Payload["decision_id"])
		if want == "200" {
			require.Equal(t, "admitted", row.Payload["outcome"])
			require.Equal(t, org, row.OrgID)
			arrivals = append(arrivals, row.ResourceID)
			results[row.ResourceID] = "status=200 detail=via_upstream"
		} else {
			require.Equal(t, "refused", row.Payload["outcome"])
			results[row.ResourceID] = "status=403 detail=ext_authz_denied"
		}
	}
	check(list, read.Token, "200")
	check(lookup, read.Token, "200")
	check(invoke, read.Token, "403")
	check(invoke, full.Token, "200")
	require.Equal(t, "403", probe(meshProofHost, business.ReconcileSourceMethod, full.Token))
	revoke()
	for _, method := range methods {
		check(method, full.Token, "403")
	}
	log := kube("", "logs", "reports")
	require.Equal(t, before+len(arrivals), strings.Count(log, "arrival="))
	for _, id := range arrivals {
		require.Contains(t, log, "arrival="+id+" token_present=no")
	}
	require.Len(t, results, 7)
	waitFor(15*time.Second, func() bool {
		access := kube("", "logs", "deployment/admission", "--timestamps")
		for id, result := range results {
			if !loggedDecision(access, id, result) {
				return false
			}
		}
		return true
	})
	t.Log("all three datasource paths admitted, lookup-only invocation refused, all three refused after revocation")
}
