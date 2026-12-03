package infra

import (
	"context"

	"github.com/codefly-dev/core/wool"
)

const jobWorkerDatabaseRole = "app_job_worker"

// NewJobWorkerPool creates the cross-tenant pool reserved for the common
// inbox/outbox platform. Product request handlers continue to use app_tenant;
// every migrated workload, starting with Stripe, executes lifecycle operations
// through this boundary.
func NewJobWorkerPool(ctx context.Context) (*WorkerDatabase, error) {
	w := wool.Get(ctx).In("NewJobWorkerPool")
	connection, err := storeConnection(ctx, controlPlaneConnectionKey)
	if err != nil {
		return nil, w.Wrapf(err, "failed to get connection string")
	}
	return NewJobWorkerPoolFromURL(ctx, connection)
}

// NewJobWorkerPoolFromURL is the explicit-URL variant for integration tests.
func NewJobWorkerPoolFromURL(ctx context.Context, connectionURL string) (*WorkerDatabase, error) {
	return newWorkerPoolFromURL(ctx, connectionURL, workerPoolConfig{
		role:            jobWorkerDatabaseRole,
		applicationName: "accounts-job-worker",
		logScope:        "NewJobWorkerPool",
	})
}
