package fixtures

import (
	"context"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"accounts/pkg/business"
)

// A row grants a role to a person directly, through no team: only to a member
// of the organisation, and only a role a person can hold.
func TestARowGrantsAPersonARoleDirectly(t *testing.T) {
	fixture := func(people string) *fixtureFile {
		var f fixtureFile
		decoder := yaml.NewDecoder(strings.NewReader(`users:
  - {email: owner@example.test, provider: email, provider_id: owner}
  - {email: jane@example.test, provider: email, provider_id: jane}
  - {email: stranger@example.test, provider: email, provider_id: stranger}
organizations:
  - {name: Acme, owner: owner@example.test, members: [{email: jane@example.test, role: member}]}
installations:
  - {org: Acme, target: example-solution, owner: owner@example.test, people: ` + people + `}
`))
		decoder.KnownFields(true)
		if err := decoder.Decode(&f); err != nil {
			t.Fatal(err)
		}
		return &f
	}
	granted := fixture(`{user: [jane@example.test]}`)
	if err := validateFixture(granted); err != nil {
		t.Fatalf("a member granted a role directly is refused: %v", err)
	}
	installations, err := newInstallations(nil, nil, granted.Installations, map[string]string{"Acme": "org-1"},
		map[string]string{"owner@example.test": "user-owner", "jane@example.test": "user-jane"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := installations.pending[0].peopleIDs["user"]; len(got) != 1 || got[0] != "user-jane" {
		t.Fatalf("the row grants user to %v, want Jane alone", got)
	}
	for name, people := range map[string]string{
		"a person who is no member of the organisation": `{user: [stranger@example.test]}`,
		"the solution's machine role":                   `{solution: [jane@example.test]}`,
		"a role with nobody":                            `{user: []}`,
	} {
		if err := validateFixture(fixture(people)); err == nil {
			t.Fatalf("a row granting %s is accepted", name)
		}
	}
}

// What a fixture states for a part has one digest, and an edit has another:
// the digest is what decides whether a start applies the part again.
func TestAnEditedFixturePartHasAnotherDigest(t *testing.T) {
	row := fixtureInstallation{Org: "Acme", Target: "example-solution", Owner: "owner@example.test", People: map[string][]string{"user": {"jane@example.test"}}}
	same := row
	first, err := digestOf(row)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := digestOf(same); again != first {
		t.Fatalf("one row has two digests: %s and %s", first, again)
	}
	edited := row
	edited.People = map[string][]string{"admin": {"jane@example.test"}}
	if other, _ := digestOf(edited); other == first {
		t.Fatal("an edited row keeps its digest: a start would not apply the edit")
	}
	f := &fixtureFile{Users: []fixtureUser{{Email: "jane@example.test", Provider: "email", ProviderID: "jane"}}, Installations: []fixtureInstallation{row}}
	identity, err := identityDigest(f)
	if err != nil {
		t.Fatal(err)
	}
	f.Installations = nil
	if without, _ := identityDigest(f); without != identity {
		t.Fatal("an installation row changes the digest of the people: editing one would seed everyone again")
	}
	f.Users[0].ProviderID = "jane-2"
	if moved, _ := identityDigest(f); moved == identity {
		t.Fatal("an edited person keeps the digest of the people: a start would not apply the edit")
	}
}

// A store that keeps no record of what a fixture applied is applied to at
// every start, as before: nothing is held applied and recording is a no-op.
func TestWithoutARecordNothingIsHeldApplied(t *testing.T) {
	var none *applications
	if _, applied := none.applied(identityPart, "sha256:any"); applied {
		t.Fatal("a store that keeps no record holds a part applied")
	}
	if err := none.record(context.Background(), identityPart, "sha256:any", nil); err != nil {
		t.Fatalf("recording without a record: %v", err)
	}
	if _, before, err := none.seededBefore(context.Background(), "sha256:any"); err != nil || before {
		t.Fatalf("a store that keeps no record was seeded before: %t, %v", before, err)
	}
	held := &applications{held: map[string]business.FixtureApplication{identityPart: {Digest: "sha256:one"}}}
	if _, applied := held.applied(identityPart, "sha256:two"); applied {
		t.Fatal("a part recorded under another digest is held applied")
	}
	if _, applied := held.applied(identityPart, "sha256:one"); !applied {
		t.Fatal("a part recorded under its digest is not held applied")
	}
}
