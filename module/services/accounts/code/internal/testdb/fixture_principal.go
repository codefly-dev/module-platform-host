package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/codefly-dev/core/sdk"
)

// The fixture principal is the Postgres agent's own answer to what a test may
// arrange that the store's migration owner may not. A disposable run that
// supplies the principal's password is given one login beside the owner: a
// member of the owner, so it holds the owner's rights on the owner's relations
// and roles, that also bypasses row-level security, and so may hand BYPASSRLS
// to a role or own a view that skips a FORCE'd policy. The owner itself is
// such a role only where the store has a server to itself (a container, whose
// owner is the server's superuser); on the run server a native run shares it
// is not, and must not become one for a test's sake.
//
// A test arranges with it and asserts on the runtime logins: nothing the
// service under test opens is the fixture principal.
//
// It is as much as the owner where the owner is a superuser and no more than
// described above where it is not (the agent's fixture.go), so an arrangement
// only a superuser can make — a grant on the system catalog or on a parameter
// — is made through it where it can be and is refused by PostgreSQL elsewhere
// (FixtureSuperuser says which).

const (
	// fixtureStore is the store as a dependency invocation names it: the
	// module's name and the service's.
	fixtureStore          = "host/" + storeService
	fixturePasswordKey    = "POSTGRES_FIXTURE_PASSWORD"
	fixtureConnectionKey  = "fixture-connection"
	fixturePasswordLength = 24
)

// AskForFixturePrincipal is the dependency option that asks the Postgres agent
// for the store's fixture principal, under a password made for this run.
func AskForFixturePrincipal() (sdk.OptionFunc, error) {
	secret := make([]byte, fixturePasswordLength)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("make the fixture principal's password: %w", err)
	}
	return sdk.WithServiceSecret(fixtureStore, postgresConfiguration, fixturePasswordKey, hex.EncodeToString(secret)), nil
}

// FixtureConnection is the fixture principal's connection, which a dependency
// stack started with AskForFixturePrincipal publishes.
func FixtureConnection(ctx context.Context) (string, error) {
	connection, err := storeSecret(ctx, fixtureConnectionKey)
	if err != nil {
		return "", fmt.Errorf("the store's fixture connection (was the dependency stack started with AskForFixturePrincipal?): %w", err)
	}
	return connection, nil
}
