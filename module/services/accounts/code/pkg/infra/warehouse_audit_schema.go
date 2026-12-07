package infra

import (
	"context"
	"errors"

	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
)

// VerifyWarehouse checks the reader's credentials, backend and provisioned view.
func (r *WarehouseAuditReader) VerifyWarehouse(ctx context.Context) error {
	caps, err := r.client.Capabilities(ctx, &wh.CapabilitiesRequest{})
	if err != nil {
		return err
	}
	if caps.GetBackend() != "bigquery" || !caps.GetArrowResults() || !caps.GetParameters() {
		return errors.New("audit-read requires BigQuery with Arrow reads and query parameters")
	}
	return r.queryJSON(ctx, "SELECT id FROM audit_events_committed WHERE FALSE", nil, func(string) error { return nil })
}
