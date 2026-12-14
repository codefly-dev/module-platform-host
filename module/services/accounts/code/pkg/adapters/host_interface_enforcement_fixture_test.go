package adapters

// What the harness states of enforcement profiles and declared freshness: the
// configuration this host is booted with, the delivery workloads the cases'
// modules act as, and the decisions the core told it.

import (
	"context"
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
	"conformance-fresh-down,conformance-fresh-suspended,conformance-fresh-delegated,conformance-fresh-dep-vault,conformance-fresh-listed,conformance-profiles," +
	"conformance-fresh-unserved"

// conformanceEnforcementWorkloads are the modules of the freshness cases
// that act as their own workloads with the credential they were delivered
// with: the delegation case's relay, and the dependency case's solution and
// desk; and the unserved-module case's module, the page it calls and the page
// that one calls onward.
var conformanceEnforcementWorkloads = []string{"conformance-fresh-delegate", "conformance-fresh-dep", "conformance-fresh-dep-desk",
	"conformance-fresh-unserved", "conformance-fresh-unserved-target", "conformance-fresh-unserved-onward"}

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
		ListInProcess:       conformanceListInProcess(svc),
	}
}

// conformanceListInProcess is the suite's one hook for the list an operator
// writes in AUTHORITY_IN_PROCESS_MODULES: the list stated again with one
// module added or dropped, through the one function the boot states it
// through (SetAuthorityEnforcement). Nothing else is touched: the core asks
// this host for the list as it stands (business.Service's permitsInProcess)
// on every call, so the change decides the next call on the process the
// suite is connected to, with no restart, and the core applies its own rule
// for a module no longer on it. The suite names three modules through it:
// the unserved-module case's, the installation-owned case's first solution
// and the access suite's second (Fixture.Enforcement and AccessCase carry
// the same function).
func conformanceListInProcess(svc *business.Service) func(context.Context, string, bool) error {
	return func(_ context.Context, module string, listed bool) error {
		stated := svc.AuthorityEnforcement()
		stated.InProcessModules = slices.DeleteFunc(stated.InProcessModules, func(name string) bool { return name == module })
		if listed {
			stated.InProcessModules = append(stated.InProcessModules, module)
			slices.Sort(stated.InProcessModules)
		}
		svc.SetAuthorityEnforcement(stated)
		return nil
	}
}
