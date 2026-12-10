package adapters

// What the harness states of enforcement profiles and declared freshness: the
// configuration this host is booted with, the delivery workloads the cases'
// modules act as, and the decisions the core told it.

import (
	"slices"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"github.com/stretchr/testify/require"

	"accounts/pkg/business"
)

// conformanceInProcessModules are the modules this host is configured to
// permit the in-process enforcement profile, as an operator lists them in
// AUTHORITY_IN_PROCESS_MODULES: the ones the suite delivers under it.
// conformance-unlisted is delivered under it too and is not listed.
const conformanceInProcessModules = "conformance-fresh-declared,conformance-fresh-approved,conformance-fresh-revoked,conformance-fresh-revoked-live," +
	"conformance-fresh-down,conformance-fresh-suspended,conformance-fresh-delegated,conformance-fresh-dep-vault,conformance-fresh-listed,conformance-profiles"

// conformanceEnforcementWorkloads are the modules of the freshness cases
// that act as their own workloads with the credential they were delivered
// with: the delegation case's relay, and the dependency case's solution and
// desk.
var conformanceEnforcementWorkloads = []string{"conformance-fresh-delegate", "conformance-fresh-dep", "conformance-fresh-dep-desk"}

// conformanceEnforcement is the enforcement configuration of the harness's
// host, read as the boot reads the federation group's three settings
// (configuredAuthorityEnforcement): the listed modules, the built-in ceiling,
// and no profile required.
func conformanceEnforcement(t *testing.T) business.AuthorityEnforcement {
	t.Helper()
	enforcement, err := business.ParseAuthorityEnforcement(conformanceInProcessModules, "", "")
	require.NoError(t, err)
	return enforcement
}

// conformanceEnforcementCase states to the suite what the host was configured
// with, read back from the host, and every decision its core told it.
func conformanceEnforcementCase(svc *business.Service, tap *decisionTap) *conformance.EnforcementCase {
	configured := svc.AuthorityEnforcement()
	return &conformance.EnforcementCase{
		Decisions: func() []conformance.DecisionRecord {
			tap.mu.Lock()
			defer tap.mu.Unlock()
			return slices.Clone(tap.all)
		},
		MaxFreshnessSeconds: configured.MaxFreshnessSeconds(),
		RequiresEnforcement: configured.RequireProfile,
	}
}
