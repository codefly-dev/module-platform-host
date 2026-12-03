package infra

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
)

// WorkerDatabase owns a dedicated Maintenance capability and its lifecycle.
// It exposes only library-bound transactions, never the underlying pool.
type WorkerDatabase struct {
	Maintenance *scopedpostgres.Maintenance
	close       func()
}

// Close releases the worker's database connections.
func (db *WorkerDatabase) Close() {
	if db != nil && db.close != nil {
		db.close()
	}
}

// Read runs one cross-tenant read under this worker's restricted role.
func (db *WorkerDatabase) Read(ctx context.Context, fn func(context.Context, scopedpostgres.ReadTx) error) error {
	if db == nil || db.Maintenance == nil {
		return errors.New("worker maintenance capability is unavailable")
	}
	reader, err := db.Maintenance.Reader(ctx)
	if err != nil {
		return err
	}
	return reader.InTransaction(ctx, fn)
}

// Write runs one cross-tenant write under this worker's restricted role.
func (db *WorkerDatabase) Write(ctx context.Context, fn func(context.Context, scopedpostgres.WriteTx) error) error {
	if db == nil || db.Maintenance == nil {
		return errors.New("worker maintenance capability is unavailable")
	}
	writer, err := db.Maintenance.Writer(ctx)
	if err != nil {
		return err
	}
	return writer.InTransaction(ctx, fn)
}

type workerPoolConfig struct {
	role            string
	applicationName string
	logScope        string
}

// newWorkerPoolFromURL retains the worker's existing role and pool limit while
// delegating connection qualification and transaction ownership to Maintenance.
func newWorkerPoolFromURL(ctx context.Context, connectionURL string, worker workerPoolConfig) (*WorkerDatabase, error) {
	if worker.role == "" || worker.applicationName == "" || worker.logScope == "" {
		return nil, errors.New("worker role, application name, and log scope are required")
	}
	profileName, err := DatabaseTransportProfile()
	if err != nil {
		return nil, err
	}
	if _, err := parseDatabaseTransport(connectionURL, profileName, false); err != nil {
		return nil, err
	}
	// The deployment's identity and transport stay unchanged. The label and
	// pool size describe this workload; they grant no database authority.
	target, err := url.Parse(connectionURL)
	if err != nil {
		return nil, errors.New("invalid worker connection URL")
	}
	query := target.Query()
	query.Set("application_name", worker.applicationName)
	target.RawQuery = query.Encode()
	profile := scopedpostgres.ConnectionProfile{}
	switch profileName {
	case "verified-tls":
		profile.Transport = scopedpostgres.VerifiedTLS
	case "local-identity-proxy":
		profile.Transport = scopedpostgres.LocalIdentityProxy
	}
	maintenance, closeMaintenance, err := scopedpostgres.OpenMaintenance(ctx, target.String(), worker.role,
		scopedpostgres.WithMaxConnections(4),
		scopedpostgres.WithMaintenanceConnectionProfile(profile),
		scopedpostgres.WithMaintenanceConnectionPolicy(requireControlPlaneLoginAuthority),
		scopedpostgres.WithoutNestedTransactions(),
	)
	if err != nil {
		return nil, fmt.Errorf("%s maintenance: %w", worker.logScope, err)
	}
	return &WorkerDatabase{Maintenance: maintenance, close: closeMaintenance}, nil
}
