package business

import "context"

// FixtureApplication is what a start recorded of one part of the selected
// fixture once it had applied it: the digest of the part as the fixture
// stated it, and what a later start needs of it without writing anything.
type FixtureApplication struct {
	Digest string
	Detail []byte
}

// FixtureApplicationStore is a store that keeps what a selected fixture has
// already applied to it, so the next start over the same store leaves it as
// it stands. Both run on the control plane.
type FixtureApplicationStore interface {
	// FixtureApplications answers every part fixture has applied, by part.
	FixtureApplications(ctx context.Context, fixture string) (map[string]FixtureApplication, error)
	// RecordFixtureApplication records part as applied, over what was
	// recorded of it before.
	RecordFixtureApplication(ctx context.Context, fixture, part string, application FixtureApplication) error
}
