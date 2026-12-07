package infra

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"accounts/pkg/business"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/ipc"
	"github.com/apache/arrow-go/v18/arrow/memory"
	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
	"github.com/jackc/pgx/v5"
)

// WarehouseAuditWriter drains committed audit facts into the selected warehouse.
type WarehouseAuditWriter struct {
	store   *PostgresStore
	client  wh.WarehouseClient
	dataset string
}

func NewWarehouseAuditWriter(store *PostgresStore, client wh.WarehouseClient, dataset string) (*WarehouseAuditWriter, error) {
	if store == nil || client == nil || dataset == "" {
		return nil, errors.New("warehouse audit writer requires store, client and dataset")
	}
	return &WarehouseAuditWriter{store: store, client: client, dataset: dataset}, nil
}

func (w *WarehouseAuditWriter) StageAuditEvent(ctx context.Context, entry business.AuditEntry, resolved business.ResolvedAuditEvent) error {
	entry.IdempotencyKey = ""
	entry.CreatedAt = entry.CreatedAt.UTC().Truncate(time.Microsecond)
	if entry.SchemaVersion == 0 {
		entry.SchemaVersion = 1
	}
	if entry.Payload == nil {
		entry.Payload = map[string]any{}
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	category, namespace := resolved.Category(), resolved.Definition.Namespace
	// The first committed occurrence fixes the event time. An idempotent caller
	// may supply only a stable ID and let EmitTx fill in the time on every attempt.
	entry.CreatedAt = time.Time{}
	witness, err := json.Marshal(struct {
		Category, Namespace string
		Event               business.AuditEntry
	}{category, namespace, entry})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(witness)
	// An identical retry conflicts on (id,digest); a divergent retry still violates the id primary key.
	_, err = w.store.getQueryExecutor(ctx).Exec(ctx, `INSERT INTO public.warehouse_audit_receipts
      (event_id, digest, org_id, actor_id, category, namespace, event_json)
      VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (event_id,digest) DO NOTHING`,
		entry.ID, digest[:], nilIfEmpty(entry.OrgID), nilIfNotUUID(entry.ActorID), category, namespace, string(data))
	return err
}

// Each worker owns one committed row during the RPC. An ambiguous acknowledgement
// leaves it pending; the warehouse view deduplicates retried inserts by event ID.
func (w *WarehouseAuditWriter) PublishReceipts(ctx context.Context) (int, error) {
	for n := 0; n < 64; n++ {
		var sendErr error
		err := w.store.WithControlPlane(ctx, func(ctx context.Context) error {
			q := w.store.getQueryExecutor(ctx)
			var id, category, namespace, data string
			err := q.QueryRow(ctx, `SELECT event_id::text, category, namespace, event_json FROM public.warehouse_audit_receipts
                        WHERE event_json IS NOT NULL AND available_at <= now() ORDER BY available_at,event_id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id, &category, &namespace, &data)
			if err != nil {
				return err
			}
			rpcCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if sendErr = w.appendRow(rpcCtx, "audit_facts", []string{"event_id", "category", "namespace", "event_json"}, []string{id, category, namespace, data}); sendErr != nil {
				_, err := q.Exec(ctx, "UPDATE public.warehouse_audit_receipts SET available_at=clock_timestamp()+interval '10 seconds' WHERE event_id=$1", id)
				return err
			}
			_, err = q.Exec(ctx, `UPDATE public.warehouse_audit_receipts SET event_json=NULL,category=NULL,namespace=NULL WHERE event_id=$1`, id)
			return err
		})
		if err == nil && sendErr != nil {
			return n, sendErr
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
	return 64, nil
}

func (w *WarehouseAuditWriter) appendRow(ctx context.Context, table string, names, values []string) error {
	fields := make([]arrow.Field, len(names))
	for i, name := range names {
		fields[i] = arrow.Field{Name: name, Type: arrow.BinaryTypes.String}
	}
	schema := arrow.NewSchema(fields, nil)
	builder := array.NewRecordBuilder(memory.DefaultAllocator, schema)
	defer builder.Release()
	for i, value := range values {
		builder.Field(i).(*array.StringBuilder).Append(value)
	}
	record := builder.NewRecordBatch()
	defer record.Release()
	var encoded bytes.Buffer
	writer := ipc.NewWriter(&encoded, ipc.WithSchema(schema))
	if err := writer.Write(record); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := w.client.InsertRows(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(&wh.InsertRowsRequest{Kind: &wh.InsertRowsRequest_Header{Header: &wh.InsertHeader{Table: &wh.TableRef{Dataset: w.dataset, Table: table}}}}); err != nil {
		return err
	}
	if err := stream.Send(&wh.InsertRowsRequest{Kind: &wh.InsertRowsRequest_ArrowBatch{ArrowBatch: encoded.Bytes()}}); err != nil {
		return err
	}
	result, err := stream.CloseAndRecv()
	if err != nil {
		return err
	}
	if result.GetRowsInserted() != 1 || len(result.GetErrors()) != 0 {
		return fmt.Errorf("warehouse did not acknowledge the audit row in %s", table)
	}
	return nil
}

// StartPublisher drains every committed receipt until shutdown. Errors leave
// the receipt available on every replica for retry.
func (w *WarehouseAuditWriter) StartPublisher(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			attempt, stop := context.WithTimeout(ctx, 30*time.Second)
			n, err := w.PublishReceipts(attempt)
			stop()
			if err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "warehouse audit publication failed", "error", err)
			}
			if n == 64 && err == nil {
				continue
			}
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}
