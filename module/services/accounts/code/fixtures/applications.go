package fixtures

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"

	"accounts/pkg/business"
)

// A selected fixture is applied to a store once. The host applies its fixture
// at every start, and a start over a store an earlier one already seeded must
// leave it as it stands: writing every person, membership and team again
// moves the organisation's authorization revision, which ends every
// capability issued before the restart, and making every grant and team seat
// of a fixture installation again gives back a role an administrator revoked
// and puts back a person they took off a team.
//
// So each part of the fixture a start applies is recorded in the store with
// the digest of what the fixture states for it (business.FixtureApplicationStore,
// migration 90): the people, organisations, teams, agents, roles, assignments
// and collections as one part, and each role-gated installation as a part of
// its own, recorded once it is installed and its people hold their roles. A
// start that finds a part recorded under the same digest does not apply it.
// An edited fixture states another digest, and the edited part is applied
// again over what stands, as it always was: editing the fixture is asking
// for it.
//
// What is not recorded is applied at every start as before: a module that
// declares no roles is consented to again by its row (Installations.Converge),
// which is how a store from before a consent snapshot was required is
// repaired, and which nobody can revoke through the host's interfaces.
//
// A store that keeps no record (business.FixtureApplicationStore) is applied
// to at every start.

// identityPart is the part holding everything a fixture seeds but its
// installations.
const identityPart = "identity"

// seededIdentity is what the identity part resolved to: the ids a later start
// reads instead of seeding again.
type seededIdentity struct {
	Users         map[string]string `json:"users"`
	Organizations map[string]string `json:"organizations"`
	Teams         []seededTeam      `json:"teams"`
}

// seededTeam is one team's id, by its organisation's name and its own.
type seededTeam struct {
	Org  string `json:"org"`
	Name string `json:"name"`
	ID   string `json:"id"`
}

// seededTeams are the teams f seeds that the seed resolved, by ids as
// seedTeams keys them (fixtureScopedKey).
func seededTeams(f *fixtureFile, ids map[string]string) []seededTeam {
	var out []seededTeam
	for _, team := range f.Teams {
		if id, ok := ids[fixtureScopedKey(team.Org, team.Name)]; ok {
			out = append(out, seededTeam{Org: team.Org, Name: team.Name, ID: id})
		}
	}
	return out
}

// teamIDs is the seeded teams keyed as seedTeams keys them.
func (s seededIdentity) teamIDs() map[string]string {
	out := make(map[string]string, len(s.Teams))
	for _, team := range s.Teams {
		out[fixtureScopedKey(team.Org, team.Name)] = team.ID
	}
	return out
}

// applications is what the selected fixture has applied to the store, as the
// start read it, and where it records what it applies. A nil one records
// nothing and holds nothing applied.
type applications struct {
	service *business.Service
	store   business.FixtureApplicationStore
	fixture string
	held    map[string]business.FixtureApplication
}

// readApplications reads what fixture has applied to service's store; nil
// when the store keeps no record.
func readApplications(ctx context.Context, service *business.Service, fixture string) (*applications, error) {
	store, keeps := service.Store().(business.FixtureApplicationStore)
	if !keeps {
		return nil, nil
	}
	a := &applications{service: service, store: store, fixture: fixture}
	if err := service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		var err error
		a.held, err = store.FixtureApplications(ctx, fixture)
		return err
	}); err != nil {
		return nil, fmt.Errorf("read what fixture %s already applied to this store: %w", fixture, err)
	}
	return a, nil
}

// applied answers what was recorded of part when it was applied as the
// fixture states it now (digest).
func (a *applications) applied(part, digest string) (business.FixtureApplication, bool) {
	if a == nil {
		return business.FixtureApplication{}, false
	}
	held, ok := a.held[part]
	return held, ok && held.Digest == digest
}

// record records part as applied.
func (a *applications) record(ctx context.Context, part, digest string, detail any) error {
	if a == nil {
		return nil
	}
	application := business.FixtureApplication{Digest: digest}
	if detail != nil {
		raw, err := json.Marshal(detail)
		if err != nil {
			return err
		}
		application.Detail = raw
	}
	if err := a.service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
		return a.store.RecordFixtureApplication(ctx, a.fixture, part, application)
	}); err != nil {
		return fmt.Errorf("record that fixture %s applied its %s: %w", a.fixture, part, err)
	}
	a.held[part] = application
	return nil
}

// digestOf is the digest of one part of a fixture as it is stated.
func digestOf(stated any) (string, error) {
	raw, err := yaml.Marshal(stated)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// identityDigest is the digest of everything f seeds but its installations.
func identityDigest(f *fixtureFile) (string, error) {
	identity := *f
	identity.Installations = nil
	return digestOf(identity)
}

// seededBefore answers the ids the identity part resolved to when an earlier
// start applied it as f states it now, and whether one did. A store emptied
// since (an organisation the record names is gone) was not: it is seeded
// again.
func (a *applications) seededBefore(ctx context.Context, digest string) (seededIdentity, bool, error) {
	held, ok := a.applied(identityPart, digest)
	if !ok {
		return seededIdentity{}, false, nil
	}
	var seeded seededIdentity
	if err := json.Unmarshal(held.Detail, &seeded); err != nil {
		return seededIdentity{}, false, nil
	}
	for _, id := range seeded.Organizations {
		var stands bool
		if err := a.service.Store().WithControlPlane(ctx, func(ctx context.Context) error {
			var err error
			stands, err = a.service.Store().OrganizationIDExists(ctx, id)
			return err
		}); err != nil {
			return seededIdentity{}, false, err
		}
		if !stands {
			return seededIdentity{}, false, nil
		}
	}
	return seeded, true, nil
}

// installationPart names the part one declared installation is recorded as.
func installationPart(orgID, target string) string {
	return "installation:" + orgID + "/" + target
}
