//go:build !pure

package adapters

import (
	"fmt"
	"os"
	"regexp"
	"testing"
)

// A helper process is this test binary started again by a test that needs a
// second operating-system process of the host: the binary is the only
// executable that links the package's real servers together with its test
// fixtures. A helper is not a test of the package. It proves nothing by
// itself, and as a test it could only report SKIP in every run that did not
// start it, which reads as a proof left out. So none is declared as one.
//
// TestMain asks here first. The starter names the helper by the environment
// variable it hands the helper's input in, and selects it with -test.run under
// the name it has always had, so a starter outside this module
// (qualification/module-authority, which compiles this package with go test
// -c) needs nothing new. The helper runs under a testing.T of its own, which
// the fixtures it shares with the tests take, and the process exits with that
// one function's result.
type helperProcess struct {
	// name is what the starter passes to -test.run.
	name string
	// env is the variable whose presence starts the helper.
	env string
	// serve runs until the starter closes the helper's stdin.
	serve func(*testing.T)
}

// helperProcesses is every helper this binary can be started as.
var helperProcesses = []helperProcess{
	// A second replica of accounts (host_interface_replica_process_test.go).
	{name: "TestAccountsReplicaProcess", env: replicaProcessEnv, serve: accountsReplicaProcess},
	// The accounts half of the module-authority contract host
	// (module_authority_contract_host_test.go).
	{name: "TestModuleAuthorityContractHost", env: moduleAuthorityContractEnv, serve: moduleAuthorityContractHost},
}

// serveIfStartedAsHelperProcess returns when this process is a run of the
// package's tests, and otherwise serves the one helper it was started as and
// exits. Two inputs at once are refused: a process is one helper.
func serveIfStartedAsHelperProcess() {
	var started []helperProcess
	for _, helper := range helperProcesses {
		if os.Getenv(helper.env) != "" {
			started = append(started, helper)
		}
	}
	switch len(started) {
	case 0:
		return
	case 1:
	default:
		fmt.Fprintf(os.Stderr, "helper process: %s and %s are both set, and a process is one helper\n", started[0].env, started[1].env)
		os.Exit(2)
	}
	helper := started[0]
	// testing.Main parses the flags the starter passed (-test.run, -test.v,
	// -test.timeout), runs the helper as the one test this process has and
	// exits with its result. A -test.run that does not select it runs nothing
	// and says so, as it would for any test.
	testing.Main(regexp.MatchString, []testing.InternalTest{{Name: helper.name, F: helper.serve}}, nil, nil)
}
