//go:build meshconformance

package adapters

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authorityv1 "accounts/pkg/gen/host/authority/v1"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// The aggregate suite traverses two additional proxies for every RPC.
// Reserve time for a slow shared runner without changing any credential,
// per-request timeout, or conformance assertion. The Go deadline still
// bounds the whole run and conformanceContext reserves teardown time.
const conformanceCeiling = 75 * time.Minute

// dialHostFixture keeps the suite's fixture lifecycle, but routes its RPCs
// through two byte relays with injected Istio proxies. There is no direct
// connection fallback. Every fresh listener gets its own immutable route.
func dialHostFixture(t *testing.T, port uint16) (*grpc.ClientConn, func()) {
	t.Helper()
	name := "fixture-" + uuid.NewString()[:12]
	cluster := os.Getenv("MESH_PROOF_CONTEXT")
	require.True(t, strings.HasPrefix(cluster, "k3d-authz-"), "select a disposable k3d-authz- cluster")
	args := []string{"--context", cluster, "-n", "host-contract"}
	kube := func(input string, cmd ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "kubectl", append(args, cmd...)...)
		c.Stdin = strings.NewReader(input)
		out, err := c.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return strings.TrimSpace(string(out))
	}
	api, err := url.Parse(kube("", "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"))
	require.NoError(t, err)
	require.True(t, net.ParseIP(api.Hostname()).IsLoopback())
	require.Equal(t, cluster+"-server-0", kube("", "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"))
	require.Equal(t, "STRICT", kube("", "get", "peerauthentication", "strict", "-o", "jsonpath={.spec.mtls.mode}"))
	template, err := os.ReadFile("testdata/istio/relay.yaml.in")
	require.NoError(t, err)
	// The relay must not use the Host port for its own Service. Envoy
	// would route the last hop back to the Service by its HTTP/2 authority.
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	// A restarted host serves subsequent subtests. Only closing its client
	// connection should tear down the route, even when the subtest ends.
	// Roll back partial setup on any failure before handing it to the caller.
	var forward *exec.Cmd
	var conn *grpc.ClientConn
	var handedOff bool

	remote := strconv.Itoa(reserved.Addr().(*net.TCPAddr).Port)
	manifest := strings.NewReplacer("@NAME@", name, "@PORT@", remote, "@HOST_PORT@", strconv.Itoa(int(port))).Replace(string(template))
	closeConn := sync.OnceFunc(func() {
		if conn != nil {
			_ = conn.Close()
		}
		if forward != nil && forward.Process != nil {
			_ = forward.Process.Kill()
			_ = forward.Wait()
		}
		_ = reserved.Close()
		kube(manifest, "delete", "--ignore-not-found", "--wait=false", "-f", "-")
	})
	defer func() {
		if !handedOff {
			closeConn()
		}
	}()
	kube(manifest, "create", "-f", "-")
	caller := "pod/caller-" + name
	defer func() {
		if !handedOff {
			for _, pod := range []string{name, "caller-" + name} {
				t.Logf("%s: %s", pod, kube("", "logs", pod, "-c", "istio-proxy", "--tail=5"))
			}
		}
	}()
	kube("", "wait", "--for=condition=Ready", "--timeout=75s", caller, "pod/"+name)
	for _, pod := range []string{caller, "pod/" + name} {
		require.Equal(t, "istio", kube("", "get", pod, "-o", `jsonpath={.metadata.labels.security\.istio\.io/tlsMode}`))
	}
	forward = exec.Command("kubectl", append(args, "port-forward", "--address", "127.0.0.1", caller, ":"+remote)...)
	forward.Stderr = os.Stderr
	pipe, err := forward.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, forward.Start())

	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(pipe)
		if scanner.Scan() {
			ready <- scanner.Text()
		} else {
			ready <- ""
		}
		for scanner.Scan() {
		}
	}()
	var local uint16
	select {
	case line := <-ready:
		_, err = fmt.Sscanf(line, "Forwarding from 127.0.0.1:%d -> "+remote, &local)
		require.NoError(t, err, "port-forward: %s", line)
	case <-time.After(15 * time.Second):
		t.Fatal("port forward did not start")
	}
	conn, err = grpc.NewClient(fmt.Sprintf("passthrough:///127.0.0.1:%d", local), grpc.WithAuthority(name+".host-contract.svc.cluster.local"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	client := authorityv1.NewAuthorityServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = client.Keys(ctx, &authorityv1.KeysRequest{}, grpc.WaitForReady(true))
	require.NoError(t, err)
	_, err = client.Keys(metadata.AppendToOutgoingContext(ctx, "x-contract-control", "deny"), &authorityv1.KeysRequest{})
	require.Equal(t, codes.PermissionDenied, status.Code(err), "expected mesh refusal: %v", err)
	require.Contains(t, err.Error(), "RBAC: access denied")
	for {
		log := kube("", "logs", name, "-c", "istio-proxy")
		if strings.Contains(log, "rbac_access_denied_matched_policy[ns[host-contract]-policy[contract-control]") && strings.Contains(log, "detail=via_upstream destination=inbound|"+remote+"|") {
			break
		}
		require.NoError(t, ctx.Err(), "destination Envoy must record both controls")
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("Istio checked %s: Keys admitted and then denied by contract-control", name)
	handedOff = true
	return conn, closeConn
}
