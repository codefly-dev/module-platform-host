package adapters

// A second replica of accounts, as a process of its own.
//
// The restartable host (host_interface_production_restart_test.go) is one
// process: the test's. This file starts the same host a second time in
// another operating-system process, the test binary run again as a helper
// (TestAccountsReplicaProcess: accountsReplicaProcess in
// host_interface_two_processes_test.go, served by the package's TestMain
// through helper_process_test.go), over the same Postgres and handed the same
// configuration, as values in a file: the fixture's name, the signing key's
// seed, the key service's key, the delivery coordinate and the pinned release
// key's id, and the pods the cluster runs. Nothing else is shared. The helper
// runs restartableHost.serve, the start the first process runs, so it serves
// the package's real servers on a listener of its own, with its own
// package-level service, module registry, audience vocabulary and key ring
// view: a replica's memory, which the first process cannot reach and which
// cannot reach the first's.
//
// What the helper adds to a start is the one thing accounts' binary runs
// beside its servers that a rotation across replicas depends on: the timer on
// which a process reads which key signs (keepWorkContextKeyring in
// work_context_keys.go, every workContextKeyFollowInterval). The binary's
// function is package main's; the helper calls the same service method on the
// same interval (replicaKeyFollowInterval).

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/network"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

const (
	// replicaProcessEnv names the file the helper reads its start from.
	replicaProcessEnv = "ACCOUNTS_REPLICA_PROCESS"
	// replicaReady prefixes the line the helper announces its port on.
	replicaReady = "ACCOUNTS_REPLICA_READY "
	// replicaKeyFollowInterval is how often the helper reads which Work
	// Context key signs: accounts' own interval (workContextKeyFollowInterval
	// in work_context_keys.go), which bounds how long a replica signs with a
	// key another replica promoted away from.
	replicaKeyFollowInterval = 5 * time.Second
	// replicaStartBudget bounds the helper's start: a store's pools, the
	// fixture, the servers and a delivery pass.
	replicaStartBudget = 2 * time.Minute
)

// replicaStart is what a second process is handed: values only.
type replicaStart struct {
	Configuration restartConfiguration
	Pods          []restartPod
}

// replicaProcess is a second process of the host, serving.
type replicaProcess struct {
	conn *grpc.ClientConn
	stop func()
}

// startReplica starts a second process of the host over the same store and
// configuration, with the pods the cluster runs now, and answers it once it
// serves. The process is stopped when the test ends, or by stop.
func (h *restartableHost) startReplica(t *testing.T) *replicaProcess {
	t.Helper()
	h.mu.Lock()
	start := replicaStart{Configuration: h.cfg, Pods: append([]restartPod(nil), h.pods...)}
	h.mu.Unlock()
	raw, err := json.Marshal(start)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "replica.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	binary, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(binary, "-test.run=^TestAccountsReplicaProcess$", "-test.v", "-test.count=1", "-test.timeout=30m")
	// The helper is no test of the package: TestMain serves it because
	// replicaProcessEnv is set. A claim is held to a run of the package's
	// tests only, so the requirement is not handed on.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CONFORMANCE_REQUIRE_CLAIM=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, replicaProcessEnv+"="+path)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	var output replicaOutput
	cmd.Stderr = &output
	require.NoError(t, cmd.Start())

	ready := make(chan int, 1)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		lines := bufio.NewScanner(stdout)
		lines.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for lines.Scan() {
			line := lines.Text()
			if rest, ok := strings.CutPrefix(line, replicaReady); ok {
				if port, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
					ready <- port
					continue
				}
			}
			_, _ = output.Write([]byte(line + "\n"))
		}
	}()
	exited := make(chan error, 1)
	go func() {
		<-drained
		exited <- cmd.Wait()
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = stdin.Close()
			// How the second process ended is said, never dropped: asked to
			// stop it exits cleanly, and killed it reports the kill.
			var ended error
			select {
			case ended = <-exited:
			case <-time.After(time.Minute):
				_ = cmd.Process.Kill()
				ended = <-exited
			}
			if ended != nil {
				t.Logf("the second process ended with: %v", ended)
			}
			if t.Failed() {
				t.Logf("the second process's output:\n%s", output.tail())
			}
		})
	}
	t.Cleanup(stop)

	select {
	case port := <-ready:
		conn, err := network.NativeGRPC(network.Native(&basev1.Endpoint{Api: "grpc"}, uint16(port)), nil)
		require.NoError(t, err)
		return &replicaProcess{conn: conn, stop: func() { _ = conn.Close(); stop() }}
	case err := <-exited:
		exited <- err
		t.Fatalf("the second process ended before it served (%v):\n%s", err, output.tail())
	case <-time.After(replicaStartBudget):
		t.Fatalf("the second process did not serve within %s:\n%s", replicaStartBudget, output.tail())
	}
	return nil
}

// replicaOutput keeps what the helper printed, for a failure's report.
type replicaOutput struct {
	mu   sync.Mutex
	data []byte
}

func (o *replicaOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.data = append(o.data, p...)
	return len(p), nil
}

func (o *replicaOutput) tail() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	const keep = 16 * 1024
	if len(o.data) > keep {
		return string(o.data[len(o.data)-keep:])
	}
	return string(o.data)
}
