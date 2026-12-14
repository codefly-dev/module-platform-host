// Command install-receiver is the receiver process of
// TestCanonicalCombinedInstallQueueThroughRuntime (accounts/pkg/adapters): a
// solution built on the maintained solution runtime, pinned in this
// directory's go.mod, that declares an install step and nothing else. The
// runtime's Serve does everything the test crosses: it listens on the endpoint
// Codefly resolved, asks the host's Check about every step it is handed, and
// runs the step only for one the host verified.
//
// It is a program of its own because the test crosses a process boundary, and
// a module of its own so that the runtime and what it depends on are pinned
// here and not in accounts' go.mod. The test builds it (installReceiverBinary).
//
// The test tells it what to be through the environment:
//
//	SOLUTION_ID               the delivered principal this process is
//	INSTALL_RECEIVER_LOG      a file that takes one line per run of the step
//	INSTALL_RECEIVER_OUTCOME  what the step answers: ack, refuse or fail
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"

	solution "github.com/codefly-dev/solution-runtime-go"
)

func main() {
	id, record, outcome := os.Getenv("SOLUTION_ID"), os.Getenv("INSTALL_RECEIVER_LOG"), os.Getenv("INSTALL_RECEIVER_OUTCOME")
	if id == "" || record == "" {
		log.Fatal("install-receiver: SOLUTION_ID and INSTALL_RECEIVER_LOG are required")
	}
	var answer error
	switch outcome {
	case "ack":
	case "refuse":
		answer = solution.RefuseInstall("example setup refused")
	case "fail":
		answer = errors.New("example setup failed")
	default:
		log.Fatalf("install-receiver: INSTALL_RECEIVER_OUTCOME is %q; it is ack, refuse or fail", outcome)
	}
	server := solution.New(solution.Manifest{ID: id}).OnInstall(func(_ context.Context, installation solution.Installation) error {
		// One line per run of the step, whatever it answers: the test counts
		// them to tell a step that ran from an acknowledgement replayed.
		if err := recordRun(record, installation, outcome); err != nil {
			return fmt.Errorf("record the step: %w", err)
		}
		return answer
	})
	log.Fatal(server.Serve())
}

func recordRun(path string, installation solution.Installation, outcome string) error {
	line, err := json.Marshal(map[string]any{
		"installation_id": installation.ID,
		"organization_id": installation.OrganizationID,
		"revision":        installation.Revision,
		"operation_id":    installation.OperationID,
		"outcome":         outcome,
	})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
