//go:build !pure && production_restart_lane

package adapters

// The restart lane's own run of the production profile's restart cases,
// while the profile's other parts (the key ring, the identity-provider
// groups) are built elsewhere and the package does not claim the profile
// yet. It is compiled only under the production_restart_lane tag and is
// meant to be run narrowed to the restart cases by name:
//
//	go test -tags production_restart_lane -run 'TestTheRestartPartOfTheProductionProfile/(a_restart|a_session|a_suspension|a_delegation|a_second)' ./pkg/adapters
//
// RunProduction refuses to run in a binary that does not claim the profile,
// so the run is made under a claim of its own (conformance.Main, given this
// test's body as the run): a narrowed run, which is never held to a claim.
// It proves nothing of the profile as a whole. Once the package claims
// production in TestMain, the one production test replaces this file.

import (
	"context"
	"testing"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
)

type restartLaneRun func() int

func (r restartLaneRun) Run() int { return r() }

func TestTheRestartPartOfTheProductionProfile(t *testing.T) {
	ctx := restartDependencies(t)
	h := newRestartableHost(t, ctx)
	h.compose(t)
	host := h.hostFixture(t)
	restart := h.restartCase(host.ViewerToken)
	restart.SeededToken, restart.SeededTarget, restart.SeededRole = restartSeededToken, restartSeededTarget, restartSeededRole
	conformance.Main(restartLaneRun(func() int {
		conformance.RunProduction(t, conformance.ProductionCase{
			Connect: h.connect, Descriptors: registeredDescriptors(t), Host: host,
			Restart: restart,
			// The suspension case stops and starts a second person, whom it
			// reads from the groups part: the token alone is named here, so
			// the two group cases fail by name on this run.
			Groups: &conformance.GroupTeamsCase{OtherMemberToken: "fixture-maya"},
		})
		return 0
	}), conformance.Core, conformance.Installations, conformance.Production)
}

// hostFixture is the conformance.Fixture fields RunProduction delivers and
// signs in with, for this host.
func (h *restartableHost) hostFixture(t *testing.T) conformance.Fixture {
	signer := h.releaseSigner
	return conformance.Fixture{
		Organization: fixtureOrganization, AdminToken: "dev-alice", ViewerToken: "dev-bob",
		HostCoordinate: h.cfg.Coordinate, HostDomain: h.cfg.Domain,
		SignManifest:       func(doc []byte) ([]byte, error) { return solutionhost.SignEnvelope(doc, signer) },
		SignAuthority:      func(doc []byte) ([]byte, error) { return delivery.Sign(doc, signer.KeyID(), signer.Sign) },
		DeliveryCredential: func(module string) string { return "delivery:" + module },
		PagePayload:        h.pagePayload,
		InstallModule: func(ctx context.Context, module string) error {
			p := h.process()
			return consentModule(ctx, p.svc, p.store, fixtureOrganization, conformanceAlex, module)
		},
	}
}
