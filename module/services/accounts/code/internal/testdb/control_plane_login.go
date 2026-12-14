package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	codefly "github.com/codefly-dev/sdk-go"
	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
)

// Helpers for adversarial login-authority tests. The production-shaped fixture
// gets its declared runtime-logins only from the published Postgres agent.

const (
	storeService           = "store"
	postgresConfiguration  = "postgres"
	ownerConnectionKey     = "owner-connection"
	readWriteConnectionKey = "read-write-connection"
)

// loginName bounds what CreateLogin interpolates into role DDL.
var loginName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// CreateLogin provisions — or re-provisions, since a persisted local store keeps
// its roles between runs — a login in the store's database the way the Postgres
// agent provisions its read-write login: LOGIN and NOINHERIT with no elevated
// attribute, CONNECT on the database, USAGE on public, membership in exactly
// roles, and the first of them as its session default. It returns a connection
// string for the login, built from the store's read-write connection with a
// fresh random password. It uses the store's local owner connection, so it works
// only against a local, password-authenticated store; the owner needs the right
// to create roles and no more, so it need not be a superuser.
func CreateLogin(ctx context.Context, name string, roles ...string) (string, error) {
	return createLogin(ctx, name, true, roles...)
}

// CreateReaderLogin provisions a login the way the Postgres agent provisions
// the read-only login once the store declares a runtime read-only role:
// NOINHERIT, CONNECT and USAGE on public, membership in readRole, and no
// session default role, so it reads only by assuming readRole for a
// transaction, as the request Store does.
func CreateReaderLogin(ctx context.Context, name, readRole string) (string, error) {
	return createLogin(ctx, name, false, readRole)
}

func createLogin(ctx context.Context, name string, sessionDefault bool, roles ...string) (string, error) {
	owner, err := storeSecret(ctx, ownerConnectionKey)
	if err != nil {
		return "", fmt.Errorf("the store's owner connection: %w", err)
	}
	readWrite, err := storeSecret(ctx, readWriteConnectionKey)
	if err != nil {
		return "", fmt.Errorf("the store's read-write connection: %w", err)
	}
	return ProvisionLogin(ctx, owner, readWrite, name, sessionDefault, roles...)
}

// ProvisionLogin is CreateLogin (sessionDefault) or CreateReaderLogin on any
// database, for a test that provisions logins on a server of its own: owner is
// the connection of a role that may create roles there, and readWrite a
// password-authenticated connection to the same database, which the login's
// own is built from.
func ProvisionLogin(ctx context.Context, owner, readWrite, name string, sessionDefault bool, roles ...string) (string, error) {
	for _, role := range append([]string{name}, roles...) {
		if !loginName.MatchString(role) {
			return "", fmt.Errorf("%q is not a plain role name", role)
		}
	}
	connection, err := url.Parse(readWrite)
	if err != nil {
		return "", fmt.Errorf("parse the store's read-write connection: %w", err)
	}
	if _, hasPassword := connection.User.Password(); !hasPassword {
		return "", errors.New("CreateLogin needs a password-authenticated local store")
	}
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	password := hex.EncodeToString(secret)

	// One connection as the store owner, opened by the Postgres library's
	// plain pool: this fixture administers roles, which no Store or
	// Maintenance may do.
	pool, closePool, err := postgres.OpenPool(ctx, owner, postgres.ConnectionProfile{}, postgres.WithMaxConnections(1))
	if err != nil {
		return "", fmt.Errorf("connect as the store owner: %w", err)
	}
	defer closePool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // a no-op after Commit

	// The Postgres agent takes this transaction lock around every role and grant
	// change it makes, its own reconcile included; without it the two collide on
	// the role catalog and one aborts with "tuple concurrently updated".
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('codefly-runtime-access:' || current_database()))`); err != nil {
		return "", fmt.Errorf("take the runtime-access lock: %w", err)
	}

	var database string
	if err := tx.QueryRow(ctx, `SELECT current_database()`).Scan(&database); err != nil {
		return "", err
	}
	login := pgx.Identifier{name}.Sanitize()
	// The store's owner is a superuser only where the store runs in its own
	// container. On a server it shares, as in a deployed cell, it is an ordinary
	// role that may create roles, and such a role may not name SUPERUSER,
	// REPLICATION or BYPASSRLS in ALTER ROLE even to restate the value already
	// there. So the attributes are stated where the role is created, and a role
	// kept from an earlier run has only the elevated ones it actually holds
	// cleared, the way the Postgres agent reconciles its own logins. A role
	// holding one this owner cannot clear still fails, as it must.
	var exists, superuser, createDB, createRole, replication, bypassRLS bool
	if err := tx.QueryRow(ctx, `
		SELECT true, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
		FROM pg_catalog.pg_roles WHERE rolname = $1`, name).Scan(
		&exists, &superuser, &createDB, &createRole, &replication, &bypassRLS); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	// The password is hex, so it needs no escaping inside the literal.
	role := `CREATE ROLE ` + login + ` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '` + password + `'`
	if exists {
		role = `ALTER ROLE ` + login + ` WITH LOGIN NOINHERIT`
		for _, attribute := range []struct {
			held  bool
			clear string
		}{{superuser, "NOSUPERUSER"}, {createDB, "NOCREATEDB"}, {createRole, "NOCREATEROLE"}, {replication, "NOREPLICATION"}, {bypassRLS, "NOBYPASSRLS"}} {
			if attribute.held {
				role += ` ` + attribute.clear
			}
		}
		role += ` PASSWORD '` + password + `'`
	}
	statements := []string{
		role,
		`REVOKE ALL PRIVILEGES ON DATABASE ` + pgx.Identifier{database}.Sanitize() + ` FROM ` + login,
		`GRANT CONNECT ON DATABASE ` + pgx.Identifier{database}.Sanitize() + ` TO ` + login,
		`GRANT USAGE ON SCHEMA public TO ` + login,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return "", fmt.Errorf("provision login %s: %w", name, err)
		}
	}
	rows, err := tx.Query(ctx, `
		SELECT granted.rolname::text
		FROM pg_catalog.pg_auth_members membership
		JOIN pg_catalog.pg_roles granted ON granted.oid = membership.roleid
		JOIN pg_catalog.pg_roles member ON member.oid = membership.member
		WHERE member.rolname = $1`, name)
	if err != nil {
		return "", err
	}
	previous, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", err
	}
	for _, role := range previous {
		if _, err := tx.Exec(ctx, `REVOKE `+pgx.Identifier{role}.Sanitize()+` FROM `+login); err != nil {
			return "", fmt.Errorf("revoke %s from %s: %w", role, name, err)
		}
	}
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `GRANT `+pgx.Identifier{role}.Sanitize()+` TO `+login); err != nil {
			return "", fmt.Errorf("grant %s to %s: %w", role, name, err)
		}
	}
	defaultRole := `ALTER ROLE ` + login + ` RESET role`
	if sessionDefault && len(roles) > 0 {
		defaultRole = `ALTER ROLE ` + login + ` SET role = '` + roles[0] + `'`
	}
	if _, err := tx.Exec(ctx, defaultRole); err != nil {
		return "", fmt.Errorf("set the session default of %s: %w", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}

	connection.User = url.UserPassword(name, password)
	return connection.String(), nil
}

func storeSecret(ctx context.Context, key string) (string, error) {
	return codefly.For(ctx).Service(storeService).Secret(postgresConfiguration, key)
}
