//go:build hostedapps

package business

import (
	"context"
	"strings"

	gen "accounts/pkg/gen/saas/accounts/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// ActivateAppTeams applies a reviewed projection and its empty role teams in
// one serializable write. Both transports use the projection from the
// signed delivery. Authority rechecks the manager, generation and revisions
// and journals each change. An upgrade never inherits earlier members.
func (s *Service) ActivateAppTeams(ctx context.Context, who authority.Person, change authority.AppChange) error {
	if change.Kind != "activate" || who.Organization == "" || change.Organization != who.Organization || change.InstallationID == "" {
		return domain.Refuse("app activation requires a scoped installation")
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return err
	}
	access, err := core.AppAccess(ctx, who, change.AppRequest)
	if err != nil {
		return err
	}
	if !access.Manager {
		return domain.Refuse("installation manager required")
	}
	candidate, err := s.SolutionAppProjection(ctx, access.Policy.Target)
	if err != nil {
		return err
	}
	if candidate.Target == "" || candidate.Target != access.Policy.Target || candidate.Digest == "" || len(candidate.Apps) == 0 {
		return domain.NotNow("incomplete signed projection")
	}
	if candidate.Digest != change.Digest || access.Policy.Digest == candidate.Digest || candidate.Generation <= access.Policy.Generation {
		return domain.NotNow("review the current delivery")
	}
	change.Generation, change.Apps = candidate.Generation, candidate.Apps
	store, ok := s.store.(AuthorityCoreStore)
	if !ok {
		return ErrAuthorityCoreUnconfigured
	}
	return store.AuthorityCoreWithConsent(s.moduleConsent).Write(ctx, func(tx authority.Tx) error {
		bound, ok := tx.(boundTx)
		if !ok {
			return ErrAuthorityCoreUnconfigured
		}
		ctx := bound.Context()
		policy, err := core.ChangeAppAccess(ctx, who, change)
		if err != nil {
			return err
		}
		teams, err := s.store.ListTeams(ctx, policy.Organization, "")
		if err != nil {
			return err
		}
		used := make(map[string]bool, len(teams))
		for _, team := range teams {
			used[strings.ToLower(strings.TrimSpace(team.Name))] = true
		}
		for _, app := range policy.Apps {
			for _, role := range []string{domain.UserRole, domain.AdminRole} {
				// These components are validated slugs from the signed policy. A
				// directory name or slug match must never select a team for a grant.
				key := policy.Target + "." + app.Name + "." + role
				id := NewIDString()
				name := key
				if used[key] {
					name += " (" + id[len(id)-12:] + ")"
				}
				path := "app-" + id
				team := &gen.Team{Id: id, OrgId: policy.Organization, Name: name, Slug: path, Path: path, Description: "App role " + key + " for installation " + policy.InstallationID}
				if err := s.store.CreateTeam(ctx, team); err != nil {
					return err
				}
				if err := s.emitTx(ctx, who.ID, "user", EventTeamCreated, "team", id, policy.Organization); err != nil {
					return err
				}
				policy, err = core.ChangeAppAccess(ctx, who, authority.AppChange{
					AppRequest: authority.AppRequest{Organization: policy.Organization, InstallationID: policy.InstallationID, App: app.Name, Digest: policy.Digest, Revision: policy.Revision},
					Kind:       "grant", Team: id, Role: role,
				})
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
}
