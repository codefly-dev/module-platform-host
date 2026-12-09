package business

// Teams fed by identity-provider groups. An administrator maps a group the
// organisation's identity provider asserts to one of the organisation's
// teams; from then on the team's members are the people the provider places
// in the group, applied per person from the groups the provider verified for
// them (ApplyIdentityProviderGroups).
//
// What a team's roles give follows its members live: the authority core reads
// a person's teams in the snapshot each decision is made in, and a
// team_members row written here moves the person's authorization revision in
// the same transaction (a trigger on the row), so everything issued through a
// team they left is refused on the next check. There is no second step that
// could be lost between the directory write and that revision.
//
// Nothing here reads an identity provider: the caller hands the groups a
// provider verified. Wiring a provider's group claim, or a provisioning feed,
// to ApplyIdentityProviderGroups is not done in this release.

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/codefly-dev/core/wool"
)

// IdentityProviderGroupTeam is one team of an organisation that follows one
// group of its identity provider.
type IdentityProviderGroupTeam struct {
	Group  string
	TeamID string
}

// IdentityProviderGroupStore keeps the mappings and applies a person's
// verified groups to the teams they feed, on the caller's transaction.
type IdentityProviderGroupStore interface {
	MapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) error
	UnmapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) (bool, error)
	ListIdentityProviderGroupTeams(ctx context.Context, orgID string) ([]IdentityProviderGroupTeam, error)
	ApplyIdentityProviderGroupTeams(ctx context.Context, orgID, userID string, groups []string) (added, removed []string, err error)
}

var (
	// ErrIdentityProviderGroupsUnsupported: the store keeps no group mappings.
	ErrIdentityProviderGroupsUnsupported = errors.New("this store keeps no identity-provider group mappings")
	// ErrIdentityProviderGroupTeamNotInOrganization: a group feeds only teams
	// of its own organisation.
	ErrIdentityProviderGroupTeamNotInOrganization = errors.New("the team is not a team of this organization")
	// ErrIdentityProviderGroupInvalid: a group is named by a non-empty,
	// trimmed name of at most 256 bytes.
	ErrIdentityProviderGroupInvalid = errors.New("an identity-provider group is named by a non-empty name of at most 256 bytes, without surrounding space")
)

func (s *Service) identityProviderGroups() (IdentityProviderGroupStore, error) {
	store, ok := s.store.(IdentityProviderGroupStore)
	if !ok {
		return nil, ErrIdentityProviderGroupsUnsupported
	}
	return store, nil
}

func validIdentityProviderGroup(group string) error {
	if group == "" || len(group) > 256 || strings.TrimSpace(group) != group {
		return ErrIdentityProviderGroupInvalid
	}
	return nil
}

// MapIdentityProviderGroup makes one of organisation orgID's teams follow
// group, recorded as actorID's act. Whether actorID may is the caller's to
// have decided (an organisation administrator), as for every team mutation.
func (s *Service) MapIdentityProviderGroup(ctx context.Context, actorID, orgID, group, teamID string) error {
	w := wool.Get(ctx).In("MapIdentityProviderGroup")
	store, err := s.identityProviderGroups()
	if err != nil {
		return err
	}
	if err := validIdentityProviderGroup(group); err != nil {
		return err
	}
	if err := s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
		if err := store.MapIdentityProviderGroup(ctx, orgID, group, teamID); err != nil {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventTeamIdentityProviderGroupMapped, "team", teamID, orgID, map[string]any{"group": group})
	}); err != nil {
		return w.Wrapf(err, "cannot map the identity-provider group")
	}
	return nil
}

// UnmapIdentityProviderGroup stops the team following group. Its members
// stay as they are: they are no longer fed by the group and are edited by
// hand again.
func (s *Service) UnmapIdentityProviderGroup(ctx context.Context, actorID, orgID, group, teamID string) error {
	w := wool.Get(ctx).In("UnmapIdentityProviderGroup")
	store, err := s.identityProviderGroups()
	if err != nil {
		return err
	}
	if err := s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
		unmapped, err := store.UnmapIdentityProviderGroup(ctx, orgID, group, teamID)
		if err != nil || !unmapped {
			return err
		}
		return s.emitTx(ctx, actorID, "user", EventTeamIdentityProviderGroupUnmapped, "team", teamID, orgID, map[string]any{"group": group})
	}); err != nil {
		return w.Wrapf(err, "cannot unmap the identity-provider group")
	}
	return nil
}

// IdentityProviderGroupTeams lists organisation orgID's mappings.
func (s *Service) IdentityProviderGroupTeams(ctx context.Context, orgID string) ([]IdentityProviderGroupTeam, error) {
	store, err := s.identityProviderGroups()
	if err != nil {
		return nil, err
	}
	var out []IdentityProviderGroupTeam
	err = s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) (err error) {
		out, err = store.ListIdentityProviderGroupTeams(ctx, orgID)
		return err
	})
	return out, err
}

// IdentityProviderGroupChange is what applying a person's verified groups
// changed: the teams they joined and the teams they left.
type IdentityProviderGroupChange struct {
	Added, Removed []string
}

// ApplyIdentityProviderGroups makes userID's membership of organisation
// orgID's group-fed teams what groups, the groups the identity provider
// verified for them, say: all of it or none of it, in one transaction, under
// the lock every mutation of that membership takes, so two applications for
// one person never interleave and the last to commit is the state. Teams no
// group feeds are untouched. A change is recorded in the audit journal in the
// same transaction; an application that changes nothing records nothing.
//
// The transaction that writes a membership row moves the person's
// authorization revision too (the row's trigger): a commit carries both, and
// a failure at any point, the audit record's included, leaves neither.
func (s *Service) ApplyIdentityProviderGroups(ctx context.Context, orgID, userID string, groups []string) (IdentityProviderGroupChange, error) {
	w := wool.Get(ctx).In("ApplyIdentityProviderGroups")
	store, err := s.identityProviderGroups()
	if err != nil {
		return IdentityProviderGroupChange{}, err
	}
	verified := slices.Clone(groups)
	slices.Sort(verified)
	verified = slices.Compact(verified)
	for _, group := range verified {
		if err := validIdentityProviderGroup(group); err != nil {
			return IdentityProviderGroupChange{}, err
		}
	}
	var change IdentityProviderGroupChange
	if err := s.store.WithOrgTx(ctx, orgID, func(ctx context.Context) error {
		change = IdentityProviderGroupChange{}
		if err := s.store.LockOrgMembership(ctx, orgID, userID); err != nil {
			return err
		}
		added, removed, err := store.ApplyIdentityProviderGroupTeams(ctx, orgID, userID, verified)
		if err != nil {
			return err
		}
		slices.Sort(added)
		slices.Sort(removed)
		if len(added) == 0 && len(removed) == 0 {
			return nil
		}
		if len(added) > 0 {
			change.Added = added
		}
		if len(removed) > 0 {
			change.Removed = removed
		}
		if err := s.emitTx(ctx, "", ActorTypeSystem, EventTeamIdentityProviderGroupsApplied, "user", userID, orgID,
			map[string]any{"user_id": userID, "groups": strings.Join(verified, ","), "added": strings.Join(added, ","), "removed": strings.Join(removed, ",")}); err != nil {
			return err
		}
		return s.identityProviderGroupFault(ctx)
	}); err != nil {
		return IdentityProviderGroupChange{}, w.Wrapf(err, "cannot apply the identity-provider groups")
	}
	return change, nil
}

type identityProviderGroupFaultKey struct{}

// WithIdentityProviderGroupFault makes the application of groups under ctx
// fail with fault after every write and before its commit: how a test holds
// the transaction to leaving nothing behind when the process dies there.
func WithIdentityProviderGroupFault(ctx context.Context, fault error) context.Context {
	return context.WithValue(ctx, identityProviderGroupFaultKey{}, fault)
}

func (s *Service) identityProviderGroupFault(ctx context.Context) error {
	fault, _ := ctx.Value(identityProviderGroupFaultKey{}).(error)
	return fault
}
