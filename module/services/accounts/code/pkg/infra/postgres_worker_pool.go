package infra

import (
	"context"
	"errors"
	"fmt"

	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
)

// WorkerDatabase is one background worker's database capability: a
// service-postgres Maintenance on the control-plane login that assumes the
// worker's own role for every transaction and clears every tenant and user
// setting. It exposes transactions only, never a pool or a connection.
type WorkerDatabase struct {
	maintenance *scopedpostgres.Maintenance
	close       func()
}

// Close releases the worker's database connections. It is idempotent.
func (db *WorkerDatabase) Close() {
	if db != nil && db.close != nil {
		db.close()
	}
}

// Read runs fn in one read-only transaction under the worker's role.
func (db *WorkerDatabase) Read(ctx context.Context, fn func(context.Context, scopedpostgres.ReadTx) error) error {
	if db == nil {
		return errWorkerDatabaseUnavailable
	}
	return withMaintenanceRead(ctx, db.maintenance, fn)
}

// Write runs fn in one read-write transaction under the worker's role: nil
// commits, an error rolls back.
func (db *WorkerDatabase) Write(ctx context.Context, fn func(context.Context, scopedpostgres.WriteTx) error) error {
	if db == nil || db.maintenance == nil {
		return errWorkerDatabaseUnavailable
	}
	writer, err := db.maintenance.Writer(ctx)
	if err != nil {
		return err
	}
	return writer.InTransaction(ctx, fn)
}

var errWorkerDatabaseUnavailable = errors.New("worker Postgres capability is unavailable")

type workerPoolConfig struct {
	role            string
	applicationName string
	logScope        string
}

// workerMaxConnections bounds each worker's pool: a worker runs a handful of
// transactions at a time, and every worker shares the control-plane login.
const workerMaxConnections = 4

// newWorkerPoolFromURL is the single role-assumption boundary for privileged
// background workers. service-postgres assumes the worker's role for each
// transaction; the role is a compile-time constant at every call site.
//
// Every worker authenticates as the control-plane login, so every new
// connection and every checkout is judged as a control-plane one is
// (requireControlPlaneLoginAuthority), and the library refuses to open on a
// role that can log in, holds an elevated attribute, owns the database or a
// table whose row security is not forced, or that the login cannot assume.
// The application name keeps each worker identifiable in pg_stat_activity.
func newWorkerPoolFromURL(ctx context.Context, connectionURL string, worker workerPoolConfig) (*WorkerDatabase, error) {
	if worker.role == "" || worker.applicationName == "" || worker.logScope == "" {
		return nil, errors.New("worker pool role, application name, and log scope are required")
	}
	if _, err := configureConnection(connectionURL, nil); err != nil {
		return nil, fmt.Errorf("%s: %w", worker.logScope, err)
	}
	options := append(controlPlaneOptions(nil, worker.applicationName),
		scopedpostgres.WithMaxConnections(workerMaxConnections))
	maintenance, closeMaintenance, err := scopedpostgres.OpenMaintenance(ctx, connectionURL, worker.role, options...)
	if err != nil {
		return nil, fmt.Errorf("%s: open the %s capability: %w", worker.logScope, worker.role, err)
	}
	return &WorkerDatabase{maintenance: maintenance, close: closeMaintenance}, nil
}
