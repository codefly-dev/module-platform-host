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
// production is not claimed yet: its fixture is three parts, of which the key
// rotation is filled (host_interface_production_test.go). claimedProfiles adds
// it for a run that asks for its filled cases by name.
func TestMain(m *testing.M) {
	os.Exit(conformance.Main(m, claimedProfiles(conformance.Core, conformance.Installations, conformance.Access, conformance.Audit, conformance.Notifications)...))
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
