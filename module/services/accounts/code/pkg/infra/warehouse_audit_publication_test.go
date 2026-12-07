//go:build !pure

package infra_test

import (
	"accounts/pkg/infra/storetx"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"accounts/pkg/business"
	"accounts/pkg/infra"

	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/ipc"
	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// A gateway that can persist a write and lose its acknowledgement, the failure
// which distinguishes retry-safe publication from counting successful RPCs.
type auditPublicationGateway struct {
	wh.UnimplementedWarehouseServer
	mu       sync.Mutex
	records  map[string]business.AuditEntry
	attempts map[string]int
	loseAck  string
}

func (g *auditPublicationGateway) InsertRows(stream wh.Warehouse_InsertRowsServer) error {
	header, err := stream.Recv()
	if err != nil {
		return err
	}
	table := header.GetHeader().GetTable().GetTable()
	batch, err := stream.Recv()
	if err != nil {
		return err
	}
	r, err := ipc.NewReader(bytes.NewReader(batch.GetArrowBatch()))
	if err != nil {
		return err
	}
	defer r.Release()
	if !r.Next() {
		return errors.New("missing Arrow record")
	}
	rec := r.RecordBatch()
	id := rec.Column(0).(*array.String).Value(0)
	_, err = stream.Recv()
	if !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing frame")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch table {
	case "audit_facts":
		var entry business.AuditEntry
		if err := json.Unmarshal([]byte(rec.Column(3).(*array.String).Value(0)), &entry); err != nil {
			return err
		}
		g.records[id] = entry

		g.attempts[id]++
	default:
		return errors.New("unexpected table")
	}
	if g.loseAck == table {
		g.loseAck = ""
		return errors.New("acknowledgement lost")
	}
	return stream.SendAndClose(&wh.InsertRowsResult{RowsInserted: 1})
}

func TestWarehouseAuditPublicationFollowsMutationCommitAndSurvivesLostAcknowledgement(t *testing.T) {
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	gateway := &auditPublicationGateway{records: map[string]business.AuditEntry{}, attempts: map[string]int{}, loseAck: "audit_facts"}
	wh.RegisterWarehouseServer(server, gateway)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///warehouse", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	writer, err := infra.NewWarehouseAuditWriter(testStore, wh.NewWarehouseClient(conn), "audit_test")
	require.NoError(t, err)
	owner := seedUser(t)
	org := seedOrg(t, owner)
	emitter, err := business.NewDurableAuditEmitter(testStore, testStore, business.WithWarehouseAuditWriter(writer), business.WithDomainEventTransport(rejectingEventTransport{}))
	require.NoError(t, err)
	_, err = auditedService(t, emitter).CreateRole(testCtx, owner, createRoleRequest(org))
	require.Error(t, err)
	require.Zero(t, countRows(t, "SELECT count(*) FROM warehouse_audit_receipts WHERE org_id=$1", org))
	require.Empty(t, gateway.records)
	entry := business.AuditEntry{ID: business.NewIDString(), OrgID: org, ActorID: owner, ActorType: "user", EventType: business.EventRoleCreated, CreatedAt: time.Unix(1750000000, 123456789).UTC()}
	stage := func(entry business.AuditEntry) error {
		return testStore.WithOrgTx(testCtx, entry.OrgID, func(ctx context.Context) error {
			return writer.StageAuditEvent(ctx, entry, business.ResolvedAuditEvent{})
		})
	}
	require.NoError(t, stage(entry))
	require.NoError(t, stage(entry))
	require.Empty(t, gateway.records)
	divergent := entry
	divergent.ResourceID = "changed"
	require.Error(t, stage(divergent))
	other := entry
	other.OrgID = seedOrg(t, owner)
	require.Error(t, stage(other))
	_, err = writer.PublishReceipts(testCtx)
	require.Error(t, err)
	require.Equal(t, 1, countRows(t, "SELECT count(*) FROM warehouse_audit_receipts WHERE org_id=$1 AND event_json IS NOT NULL", org))
	later := entry
	later.ID = business.NewIDString()
	require.NoError(t, stage(later))
	drained, err := writer.PublishReceipts(testCtx)
	require.NoError(t, err)
	require.Equal(t, 1, drained)
	require.Equal(t, 1, countRows(t, "SELECT count(*) FROM warehouse_audit_receipts WHERE event_id=$1 AND event_json IS NULL", later.ID))
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		_, err := storetx.Tx(ctx).Exec(ctx, "UPDATE public.warehouse_audit_receipts SET available_at=now() WHERE event_id=$1", entry.ID)
		return err
	}))
	n, err := writer.PublishReceipts(testCtx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoError(t, stage(entry))
	require.Zero(t, countRows(t, "SELECT count(*) FROM warehouse_audit_receipts WHERE org_id=$1 AND event_json IS NOT NULL", org))
	gateway.mu.Lock()
	records, attempts, createdAt := len(gateway.records), gateway.attempts[entry.ID], gateway.records[entry.ID].CreatedAt
	gateway.mu.Unlock()
	require.Equal(t, 2, records)
	require.Equal(t, 2, attempts)
	require.Equal(t, 123456000, createdAt.Nanosecond())
	transport := auditRelayTransport(t)
	subscription := seedWebhookSubscription(t, org, string(business.EventRoleCreated))
	emitter, err = business.NewDurableAuditEmitter(testStore, testStore, business.WithWarehouseAuditWriter(writer), business.WithDomainEventTransport(transport))
	require.NoError(t, err)
	role, err := auditedService(t, emitter).CreateRole(testCtx, owner, createRoleRequest(org))
	require.NoError(t, err)
	require.Zero(t, countAuditEvents(t, string(business.EventRoleCreated), role.GetRole().GetId()))
	_, err = transport.RelayOnce(testCtx)
	require.NoError(t, err)
	require.Equal(t, 1, countRows(t, "SELECT count(*) FROM webhook_deliveries WHERE subscription_id=$1", subscription))
	n, err = writer.PublishReceipts(testCtx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
}
