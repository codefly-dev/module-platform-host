package business

import (
	"context"

	"github.com/google/uuid"

	"accounts/pkg/auth"
)

// applySignInGroups feeds the teams of the organisation a sign-in resolved
// into from the groups its verified token asserts (auth.Claims.Groups), through
// the versioned group feed (ApplyIdentityProviderGroups).
//
// It applies nothing, and the sign-in goes on, when there is nothing to
// apply: the token carried no group claim (the provider said nothing of the
// person's groups, which is never read as "in none"), the store keeps no
// mappings, or the organisation maps no group to a team, so no team of it is
// group-fed. A group whose name no mapping could carry (empty, padded, over
// 256 bytes) feeds nothing and is left out.
//
// Once there is an answer and a team it could move, a failure to apply it
// refuses the sign-in: a session is never opened on the membership the
// provider has just contradicted.
//
// What this is, and is not. A sign-in's token is the provider's answer about
// the one person signing in, at the moment they sign in. So a person's teams
// follow their groups at their own next sign-in, never sooner: someone the
// provider removed from a group keeps the team, and what they were issued
// through it, until they sign in again, and someone who never signs in again
// keeps the membership for good. Nothing here lists a group's members, so it
// cannot assert who is in a group, only where one person stands. A refresh
// of this host's own session does not ask the provider again.
func (s *Service) applySignInGroups(ctx context.Context, claims *auth.Claims, identity *auth.Identity) error {
	if claims == nil || !claims.GroupsAsserted || identity == nil || identity.OrgID == uuid.Nil {
		return nil
	}
	if _, err := s.identityProviderGroups(); err != nil {
		return nil
	}
	orgID, userID := identity.OrgID.String(), identity.UserID.String()
	mapped, err := s.IdentityProviderGroupTeams(ctx, orgID)
	if err != nil {
		return err
	}
	if len(mapped) == 0 {
		return nil
	}
	groups := make([]string, 0, len(claims.Groups))
	for _, group := range claims.Groups {
		if validIdentityProviderGroup(group) == nil {
			groups = append(groups, group)
		}
	}
	_, err = s.ApplyIdentityProviderGroups(ctx, orgID, userID, groups)
	return err
}
