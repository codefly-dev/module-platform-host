package auditmetricstest

import (
	"context"
	"testing"

	"accounts/pkg/business"

	"github.com/stretchr/testify/require"
)

type recordedAuditReads struct {
	list, aggregate []string
}

func (r *recordedAuditReads) QueryAuditLog(_ context.Context, q business.AuditQuery) ([]business.AuditEntry, string, int32, error) {
	r.list = append(r.list, q.OrgID)
	return nil, "", 0, nil
}

func (r *recordedAuditReads) AggregateAuditLog(_ context.Context, q business.AuditQuery, _ business.AuditAggregationSpec) ([]business.AuditAggregateBucket, error) {
	r.aggregate = append(r.aggregate, q.OrgID)
	return nil, nil
}

func TestSelectedAuditReaderReceivesScopedListingAndAggregation(t *testing.T) {
	// The host store opens scope transactions but has no audit event storage.
	store := &readerStore{}
	host, err := business.NewService(store)
	require.NoError(t, err)
	reader := new(recordedAuditReads)
	host.SetAuditLogReader(reader)
	ctx := context.Background()
	query := business.AuditQuery{OrgID: "tenant-a"}
	_, _, _, err = host.QueryAuditLog(ctx, query)
	require.NoError(t, err)
	_, err = host.AggregateAuditLog(ctx, query, business.AuditAggregationSpec{})
	require.NoError(t, err)
	require.Equal(t, []string{"tenant-a"}, reader.list)
	require.Equal(t, []string{"tenant-a"}, reader.aggregate)

	resource := business.AuditQuery{OrgID: "org-a", EventType: "saas.document.ingested", Resource: "collection", ResourceID: "source-a"}
	_, err = host.AggregateAuditLogForReader(ctx, "reader", resource, business.AuditAggregationSpec{})
	require.Error(t, err)
	require.Equal(t, []string{"tenant-a"}, reader.aggregate)
	store.allowed = true
	_, err = host.AggregateAuditLogForReader(ctx, "reader", resource, business.AuditAggregationSpec{})
	require.NoError(t, err)
	require.Equal(t, []string{"tenant-a", "org-a"}, reader.aggregate)
	require.False(t, store.called)

	query.CollectionID = "unapproved"
	_, _, _, err = host.QueryAuditLog(ctx, query)
	require.Error(t, err)
	require.Len(t, reader.list, 1)
}
