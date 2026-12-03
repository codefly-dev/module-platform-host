package auditmetricstest

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"

	"accounts/pkg/adapters"
	"accounts/pkg/auth"
	"accounts/pkg/business"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/ipc"
	"github.com/apache/arrow-go/v18/arrow/memory"
	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type warehouseRows struct {
	wh.UnimplementedWarehouseServer
	header, batch []byte
	requests      chan *wh.QueryRequest
}

func (w *warehouseRows) Query(req *wh.QueryRequest, stream wh.Warehouse_QueryServer) error {
	w.requests <- req
	if err := stream.Send(&wh.QueryResponse{Kind: &wh.QueryResponse_Header{Header: &wh.QueryHeader{ArrowIpcSchema: w.header}}}); err != nil {
		return err
	}
	return stream.Send(&wh.QueryResponse{Kind: &wh.QueryResponse_ArrowBatch{ArrowBatch: w.batch}})
}

func warehouseAuditFixture(t *testing.T, values ...string) (*business.Service, *warehouseRows) {
	t.Helper()
	schema := arrow.NewSchema([]arrow.Field{{Name: "result", Type: arrow.BinaryTypes.String}}, nil)
	b := array.NewRecordBuilder(memory.DefaultAllocator, schema)
	defer b.Release()
	b.Field(0).(*array.StringBuilder).AppendValues(values, nil)
	rec := b.NewRecordBatch()
	defer rec.Release()
	var encoded bytes.Buffer
	writer := ipc.NewWriter(&encoded, ipc.WithSchema(schema))
	require.NoError(t, writer.Write(rec))
	require.NoError(t, writer.Close())
	wire := encoded.Bytes()
	// IPC's continuation token and metadata length prefix are each four bytes.
	endSchema := 8 + int(binary.LittleEndian.Uint32(wire[4:8]))
	server := &warehouseRows{header: wire[:endSchema], batch: wire[endSchema : len(wire)-8], requests: make(chan *wh.QueryRequest, 1)}
	listener := bufconn.Listen(1 << 20)
	s := grpc.NewServer()
	wh.RegisterWarehouseServer(s, server)
	served := make(chan error, 1)
	go func() { served <- s.Serve(listener) }()
	t.Cleanup(func() {
		s.Stop()
		require.NoError(t, <-served)
	})
	cc, err := grpc.NewClient("passthrough:///warehouse-test", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cc.Close()) })
	reader, err := infra.NewWarehouseAuditReader(wh.NewWarehouseClient(cc), "audit_test")
	require.NoError(t, err)
	host, err := business.NewService(&auditAPIStore{readerStore{allowed: true}})
	require.NoError(t, err)
	host.SetAuditLogReader(reader)
	return host, server
}

func TestWarehouseReadThroughAccounts(t *testing.T) {
	host, server := warehouseAuditFixture(t, `{"ID":"second","OrgID":"org-a","EventType":"saas.test.read","CreatedAt":"2026-01-02T00:00:00Z"}`, `{"ID":"first","OrgID":"org-a","CreatedAt":"2026-01-01T00:00:00Z"}`)
	query := business.AuditQuery{OrgID: "org-a", PageSize: 1, PayloadContains: map[string]any{"boundary": "scope-'a"}}
	entries, next, total, err := host.QueryAuditLog(context.Background(), query)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "second", entries[0].ID)
	require.NotEmpty(t, next)
	require.EqualValues(t, 1, total)
	req := <-server.requests
	require.Equal(t, "audit_test", req.DefaultDataset)
	require.Contains(t, req.Sql, "FROM audit_events_committed WHERE org_id = @p0")
	require.NotContains(t, req.Sql, "scope-'a")
	require.Equal(t, "scope-'a", req.Params[2].Value)
	query.PageToken = next
	_, _, _, err = host.QueryAuditLog(context.Background(), query)
	require.NoError(t, err)
	require.Contains(t, (<-server.requests).Sql, "created_at < @")
}

func TestWarehouseAggregationThroughAuthorizedScope(t *testing.T) {
	host, server := warehouseAuditFixture(t, `{"keys":["evt"],"count":3,"metrics":[{"value":3,"samples":3}]}`)
	query := business.AuditQuery{OrgID: "org-a", Resource: "collection", ResourceID: "source-a", EventType: "evt"}
	spec := business.AuditAggregationSpec{Metrics: []business.AuditMetric{{Op: "count"}}}
	buckets, err := host.AggregateAuditLogForReader(context.Background(), "other-reader", query, spec)
	require.Error(t, err)
	require.Empty(t, buckets)
	require.Empty(t, server.requests)
	buckets, err = host.AggregateAuditLogForReader(context.Background(), "reader", query, spec)
	require.NoError(t, err)
	require.Len(t, buckets, 1)
	require.Equal(t, 3.0, buckets[0].Metrics["count"])
	req := <-server.requests
	require.Contains(t, req.Sql, "FROM audit_events_committed WHERE org_id = @p0")
	require.Contains(t, req.Sql, "resource_id = @")
}

func TestWarehouseReadRejectsUnexpectedTenant(t *testing.T) {
	host, _ := warehouseAuditFixture(t, `{"ID":"wrong","OrgID":"org-b"}`)
	entries, _, _, err := host.QueryAuditLog(context.Background(), business.AuditQuery{OrgID: "org-a"})
	require.ErrorContains(t, err, "outside the requested tenant")
	require.Empty(t, entries)
}

type auditAPIStore struct{ readerStore }

func (*auditAPIStore) GetPlatformRole(context.Context, string) (string, error) { return "support", nil }
func (*auditAPIStore) WithControlPlane(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func TestWarehousePlatformAuditRPC(t *testing.T) {
	host, server := warehouseAuditFixture(t, `{"ID":"f49fe691-89d9-4005-996f-05d810c153ca","EventType":"saas.user.created","CreatedAt":"2026-01-02T00:00:00Z"}`)
	adapters.WithService(host)
	t.Cleanup(func() { adapters.WithService(nil) })
	ctx := auth.WithVerifiedRequestIdentity(context.Background(), auth.OrdinaryRequestIdentity("cc090c3e-e743-4e0b-93d5-abd4420cb7e4", ""))
	response, err := (&adapters.AuditServer{}).QueryAuditLog(ctx, &gen.QueryAuditLogRequest{PageSize: 1})
	require.NoError(t, err)
	require.Len(t, response.Events, 1)
	require.Equal(t, "f49fe691-89d9-4005-996f-05d810c153ca", response.Events[0].Id)
	require.Contains(t, (<-server.requests).Sql, "org_id IS NULL")
}
