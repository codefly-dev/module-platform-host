//go:build !pure

package adapters

import (
	"os"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

// TestMain declares the profiles of the shared conformance suite this host
// claims (conformance.Main), once for the binary that drives it. Every entry
// point then runs the claimed profiles' cases alone, and a run of every test
// of this package fails when a required entry point or a case of a claimed
// profile never ran. A run narrowed with -run cannot be held to the claim and
// says so; with CONFORMANCE_REQUIRE_CLAIM=1 it fails, which is how `make
// verify-host` and CI run this package.
//
// The hostedapps build also claims Apps. The production cases run on a host of
// their own (TestAccountsPassesTheProductionProfile,
// host_interface_production_test.go).
//
// The binary is also what a test of two processes and the module-authority
// qualification start as a helper process (helper_process_test.go). Started
// as one, it serves that helper and runs no test of the package, so no claim
// is held to it; started as anything else, it has no helper among its tests.
func TestMain(m *testing.M) {
	serveIfStartedAsHelperProcess()
	profiles := []conformance.Profile{conformance.Core, conformance.Installations, conformance.Access, conformance.Production, conformance.Audit, conformance.Notifications}
	profiles = append(profiles, appProfiles()...)
	os.Exit(conformance.Main(m, profiles...))
}

// TestAccountsPassesTheHostInterfaceConformanceSuite boots accounts over a
// fresh test store, seeds the harness's fixture and runs the shared host
// interface conformance suite against it, then the cases beyond the suite.
// It runs wherever the package's tests run with their dependencies, as every
// other store-backed test does: a switch to turn it on was a switch nothing in
// CI turned, so the suite was skipped there. It includes everything the
// fresh-store test it replaces asserted (manifest authority derived from an
// empty store, a person issued).
func TestAccountsPassesTheHostInterfaceConformanceSuite(t *testing.T) {
	runHostInterfaceFixture(t)
}

// TestHostComposition uses a fresh seeded store, with the same signed delivery
// path and real listener as the shared suite. The two hosts use process-wide
// service state, so run them serially.
func TestHostComposition(t *testing.T) {
	withHostInterfaceFixture(t, testHostComposition)
}

// TestAccountsPassesTheProductionProfile starts accounts over a store of its
// own, delivers the host's own targets once, and runs the production
// profile's cases against it. The profile shares no fixture with the suites
// TestAccountsPassesTheHostInterfaceConformanceSuite runs, and a rotation and
// a restart are the whole host's, so it is a host of its own.
func TestAccountsPassesTheProductionProfile(t *testing.T) {
	ctx := restartDependencies(t)
	h := newRestartableHost(t, ctx)
	h.compose(t)
	conformance.RunProduction(t, productionCase(t, ctx, h))
}
