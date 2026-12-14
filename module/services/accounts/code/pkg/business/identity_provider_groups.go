package business

// Teams fed by identity-provider groups. An administrator maps a group the
// organisation's identity provider asserts to one of the organisation's
// teams; from then on the team's members are the people the provider places
// in the group, applied per person from one answer of the provider.
//
// Every application goes through the authority core's versioned group feed
// (authority.Service.ApplyVerifiedGroups). The core refuses an answer older
// than the one applied to the person, one at the same version that names
// other groups, and one of another baseline than the organisation's; decides
// the person's teams; has this host's directory record them with the answer
// applied; moves the person's epoch and journals the change. This host runs
// all of it in one SERIALIZABLE transaction of its store
// (IdentityProviderGroupStore.WithIdentityProviderGroupFeed, which the core's
// own write joins): the mapping it reads, the membership rows, the answer
// recorded, the epoch and the audit record commit together or not at all.
//
// An answer reaches here one of two ways:
//
//   - ApplyVersionedIdentityProviderGroups: the provider's own counter orders
//     the answers (a provisioning resource's version). Nothing in this
//     release delivers one; the path is held to the feed's rules on the store.
//   - ApplyIdentityProviderGroups: an assertion the host verified that carries
//     no counter, which is what a sign-in's signed token is. The host orders
//     these itself, in the order it verified them (see the method).
//
// A sign-in applies the groups its verified token asserts (auth.go,
// applySignInGroups).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/core/wool"
)

// IdentityProviderGroupTeam is one team of an organisation that follows one
// group of its identity provider.
type IdentityProviderGroupTeam struct {
	Group  string
	TeamID string
}

// IdentityProviderGroupStore keeps the mappings and is the directory the
// authority core's group feed writes: the answer last applied to a person,
// the organisation's baseline and the membership rows the core decided, all
// on the caller's transaction.
type IdentityProviderGroupStore interface {
	MapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) error
	UnmapIdentityProviderGroup(ctx context.Context, orgID, group, teamID string) (bool, error)
	ListIdentityProviderGroupTeams(ctx context.Context, orgID string) ([]IdentityProviderGroupTeam, error)
	// WithIdentityProviderGroupFeed runs fn in the one transaction an
	// application is, which the authority core's write joins.
	WithIdentityProviderGroupFeed(ctx context.Context, fn func(context.Context) error) error
	IdentityProviderGroupBaseline(ctx context.Context, orgID string) (uint64, error)
	MoveIdentityProviderGroupBaseline(ctx context.Context, orgID string, baseline uint64) error
	AppliedIdentityProviderGroups(ctx context.Context, orgID, userID string) (version uint64, digest string, err error)
	RecordIdentityProviderGroupTeams(ctx context.Context, orgID, userID string, teams []string, version uint64, digest string) error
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
	// ErrIdentityProviderGroupFeedsAnotherTeam: one group feeds one team.
	ErrIdentityProviderGroupFeedsAnotherTeam = errors.New("the identity-provider group already feeds another team of this organization: one group feeds one team")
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

// IdentityProviderGroupChange is what applying one answer changed: the teams
// the person joined and the teams they left.
type IdentityProviderGroupChange struct {
	Added, Removed []string
}

// IdentityProviderGroupAnswer is one answer of an identity provider about one
// person, ordered by the provider's own counter: Version is strictly
// increasing within Baseline, the run of that counter (authority.VerifiedGroups).
type IdentityProviderGroupAnswer struct {
	Groups   []string
	Version  uint64
	Baseline uint64
}

// ApplyVersionedIdentityProviderGroups applies one answer the provider's own
// counter orders. The authority core refuses, changing nothing, an answer
// older than the one applied to the person (authority.ErrStaleGroups), one at
// the version applied that names other groups (authority.ErrConflictingGroups)
// and one of another baseline than the organisation's
// (authority.ErrOtherBaseline); the same answer again is a no-op.
func (s *Service) ApplyVersionedIdentityProviderGroups(ctx context.Context, orgID, userID string, answer IdentityProviderGroupAnswer) (IdentityProviderGroupChange, error) {
	groups, err := verifiedIdentityProviderGroups(answer.Groups)
	if err != nil {
		return IdentityProviderGroupChange{}, err
	}
	return s.applyIdentityProviderGroupFeed(ctx, orgID, userID, groups, func(context.Context, IdentityProviderGroupStore) (authority.VerifiedGroups, error) {
		return authority.VerifiedGroups{Groups: groups, Version: answer.Version, Baseline: answer.Baseline}, nil
	})
}

// ApplyIdentityProviderGroups applies groups, the groups an assertion the
// host verified places userID in at organisation orgID, when the assertion
// carries no counter of the provider's: a sign-in's signed token does not.
//
// The feed's version is then the host's own, per person and organisation:
// the order in which this host verified the person's assertions and
// committed them. An assertion naming the groups last applied carries the
// version already applied (the same answer again, a no-op); one naming other
// groups carries the next. It is read and assigned inside the transaction
// that applies it, which the store serialises per person, so versions are
// strictly increasing, one version names one answer, and two assertions for
// one person apply one after the other, never interleaved. What this order
// is not: the provider's. Two assertions verified at the same moment apply
// in the order they commit, whichever the provider issued first.
//
// All of it or none of it is applied, in one transaction. Teams no group
// feeds are untouched. A person who is no member of the organisation joins
// nothing and nothing is recorded for them.
func (s *Service) ApplyIdentityProviderGroups(ctx context.Context, orgID, userID string, groups []string) (IdentityProviderGroupChange, error) {
	verified, err := verifiedIdentityProviderGroups(groups)
	if err != nil {
		return IdentityProviderGroupChange{}, err
	}
	return s.applyIdentityProviderGroupFeed(ctx, orgID, userID, verified, func(ctx context.Context, store IdentityProviderGroupStore) (authority.VerifiedGroups, error) {
		baseline, err := store.IdentityProviderGroupBaseline(ctx, orgID)
		if err != nil {
			return authority.VerifiedGroups{}, err
		}
		version, digest, err := store.AppliedIdentityProviderGroups(ctx, orgID, userID)
		if err != nil {
			return authority.VerifiedGroups{}, err
		}
		if version == 0 || digest != identityProviderGroupsDigest(verified) {
			version++
		}
		return authority.VerifiedGroups{Groups: verified, Version: version, Baseline: baseline}, nil
	})
}

// verifiedIdentityProviderGroups is groups as one answer names them: sorted,
// each once, every name valid.
func verifiedIdentityProviderGroups(groups []string) ([]string, error) {
	verified := slices.Clone(groups)
	slices.Sort(verified)
	verified = slices.Compact(verified)
	for _, group := range verified {
		if err := validIdentityProviderGroup(group); err != nil {
			return nil, err
		}
	}
	return verified, nil
}

// identityProviderGroupsDigest names an answer's content as the authority
// core does (authority.VerifiedGroups' digest, which it does not export):
// groups is sorted and holds each name once. It only decides whether an
// assertion repeats the answer applied; were it ever to differ from the
// core's, a repeated assertion would take the next version, which is safe.
func identityProviderGroupsDigest(groups []string) string {
	sum := sha256.Sum256([]byte(strings.Join(groups, "\x00")))
	return hex.EncodeToString(sum[:])
}

type identityProviderGroupSource func(ctx context.Context, organization, person string) (authority.VerifiedGroups, error)

func (f identityProviderGroupSource) VerifiedGroups(ctx context.Context, organization, person string) (authority.VerifiedGroups, error) {
	return f(ctx, organization, person)
}

// identityProviderGroupDirectory is this host's team directory as the core's
// feed writes it (authority.MemberDirectory). The core hands each call the
// context its caller gave it, which is the feed transaction's
// (applyIdentityProviderGroupFeed): the store's methods read and write
// through it, so they run in the transaction that moves the epoch.
type identityProviderGroupDirectory struct {
	store IdentityProviderGroupStore
}

func (d identityProviderGroupDirectory) Applied(ctx context.Context, _ authority.Tx, organization, person string) (authority.AppliedGroups, error) {
	version, digest, err := d.store.AppliedIdentityProviderGroups(ctx, organization, person)
	return authority.AppliedGroups{Version: version, Digest: digest}, err
}

func (d identityProviderGroupDirectory) SetTeams(ctx context.Context, _ authority.Tx, organization, person string, teams []string, applied authority.AppliedGroups) error {
	return d.store.RecordIdentityProviderGroupTeams(ctx, organization, person, teams, applied.Version, applied.Digest)
}

func (d identityProviderGroupDirectory) Baseline(ctx context.Context, _ authority.Tx, organization string) (uint64, error) {
	return d.store.IdentityProviderGroupBaseline(ctx, organization)
}

func (d identityProviderGroupDirectory) Rebaseline(ctx context.Context, _ authority.Tx, organization string, baseline uint64) error {
	return d.store.MoveIdentityProviderGroupBaseline(ctx, organization, baseline)
}

type appliedIdentityProviderGroupsKey struct{}

// appliedIdentityProviderGroups is the groups of the answer being applied
// under ctx, for the audit record the core's journal writes of it.
func appliedIdentityProviderGroups(ctx context.Context) ([]string, bool) {
	groups, ok := ctx.Value(appliedIdentityProviderGroupsKey{}).([]string)
	return groups, ok
}

// applyIdentityProviderGroupFeed runs one application through the authority
// core's group feed in one transaction of the store: it takes the lock every
// mutation of the person's membership takes, reads the organisation's group
// → team map, asks answer for the provider's answer (inside the transaction,
// so an answer the host orders reads the version it follows from there), and
// has the core apply it.
func (s *Service) applyIdentityProviderGroupFeed(ctx context.Context, orgID, userID string, groups []string,
	answer func(context.Context, IdentityProviderGroupStore) (authority.VerifiedGroups, error)) (IdentityProviderGroupChange, error) {
	w := wool.Get(ctx).In("ApplyIdentityProviderGroups")
	store, err := s.identityProviderGroups()
	if err != nil {
		return IdentityProviderGroupChange{}, err
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return IdentityProviderGroupChange{}, w.Wrapf(err, "teams are fed from groups through the authority core")
	}
	var change IdentityProviderGroupChange
	if err := store.WithIdentityProviderGroupFeed(ctx, func(ctx context.Context) error {
		change = IdentityProviderGroupChange{}
		if err := s.store.LockOrgMembership(ctx, orgID, userID); err != nil {
			return err
		}
		mapped, err := store.ListIdentityProviderGroupTeams(ctx, orgID)
		if err != nil {
			return err
		}
		feeds := authority.GroupTeams{}
		for _, m := range mapped {
			feeds[m.Group] = m.TeamID
		}
		sync := authority.GroupSync{
			Source: identityProviderGroupSource(func(ctx context.Context, _, _ string) (authority.VerifiedGroups, error) {
				return answer(ctx, store)
			}),
			Teams:     func(string) authority.GroupTeams { return feeds },
			Directory: identityProviderGroupDirectory{store: store},
		}
		applied, err := core.ApplyVerifiedGroups(context.WithValue(ctx, appliedIdentityProviderGroupsKey{}, groups), sync, orgID, userID)
		var refusal *domain.Refusal
		if errors.Is(err, domain.ErrNotFound) || (errors.As(err, &refusal) && refusal.Code == domain.NotFound) {
			// No member of the organisation: nothing to feed, nothing recorded.
			return nil
		}
		if err != nil {
			return err
		}
		change = IdentityProviderGroupChange{Added: applied.Joined, Removed: applied.Left}
		return s.identityProviderGroupFault(ctx)
	}); err != nil {
		return IdentityProviderGroupChange{}, w.Wrapf(err, "cannot apply the identity-provider groups")
	}
	return change, nil
}

// RebaselineIdentityProviderGroups tells this host that the counter of
// organisation orgID's identity provider started again: baseline is the new
// run's, greater than the organisation's, and from then on only answers
// under it apply, the first whatever its version. It is the host operator's
// act, recorded with operator's name and reason in the audit journal in the
// transaction that moves the baseline; whoever calls it has authenticated
// the operator it names (authority.Service.RebaselineGroupsAsHost). It moves
// no membership and ends no capability by itself; the answers that follow do.
func (s *Service) RebaselineIdentityProviderGroups(ctx context.Context, operator, orgID string, baseline uint64, reason string) error {
	store, err := s.identityProviderGroups()
	if err != nil {
		return err
	}
	core, err := s.AuthorityCore()
	if err != nil {
		return fmt.Errorf("teams are fed from groups through the authority core: %w", err)
	}
	return store.WithIdentityProviderGroupFeed(ctx, func(ctx context.Context) error {
		return core.RebaselineGroupsAsHost(ctx, operator, authority.GroupSync{Directory: identityProviderGroupDirectory{store: store}}, orgID, baseline, reason)
	})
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
