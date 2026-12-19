//go:build hostedapps

package adapters

import (
	"context"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"

	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
)

func appProfiles() []conformance.Profile { return []conformance.Profile{conformance.Apps} }

func enableFixtureApps(s *business.Service) { s.EnableSolutionApps() }

func configureAppFixture(f *conformance.Fixture, svc *business.Service, finance string) {
	f.Apps = &conformance.AppFixture{MemberToken: "fixture-maya", Team: finance, SetMember: func(ctx context.Context, person, team string, joined bool) error {
		if joined {
			return svc.AddTeamMember(ctx, conformanceAlex, &gen.AddTeamMemberRequest{TeamId: team, UserId: person, Role: gen.TeamRole_TEAM_ROLE_MEMBER})
		}
		return svc.RemoveTeamMember(ctx, conformanceAlex, &gen.RemoveTeamMemberRequest{TeamId: team, UserId: person})
	}}
}
