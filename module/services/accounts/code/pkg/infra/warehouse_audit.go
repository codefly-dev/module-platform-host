package infra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"accounts/pkg/business"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/ipc"
	wh "github.com/codefly-dev/service-warehouse/gen/codefly/warehouse/v0"
)

// WarehouseAuditReader queries the host-owned committed-event view through
// service-warehouse. Only this view may expose audit events to application reads;
// the writer's prepared rows are private.
type WarehouseAuditReader struct {
	client  wh.WarehouseClient
	dataset string
}

func NewWarehouseAuditReader(client wh.WarehouseClient, dataset string) (*WarehouseAuditReader, error) {
	if client == nil || dataset == "" {
		return nil, errors.New("warehouse audit reader requires a client and dataset")
	}
	return &WarehouseAuditReader{client: client, dataset: dataset}, nil
}

type warehouseAuditQuery struct {
	params []*wh.QueryParam
}

func (s *warehouseAuditQuery) bind(t wh.ColumnType, v string) string {
	name := fmt.Sprintf("p%d", len(s.params))
	s.params = append(s.params, &wh.QueryParam{Name: name, Type: t, Value: v})
	return "@" + name
}

const (
	whText    = wh.ColumnType_COLUMN_TYPE_STRING
	whInt     = wh.ColumnType_COLUMN_TYPE_INT64
	whInstant = wh.ColumnType_COLUMN_TYPE_TIMESTAMPTZ
)

func (s *warehouseAuditQuery) predicates(q business.AuditQuery) ([]string, error) {
	if q.CollectionID != "" {
		return nil, errors.New("uncompiled collection filter: reader authorization required")
	}
	var predicates []string
	for _, p := range []struct{ col, val string }{
		{"org_id", q.OrgID}, {"actor_id", q.ActorID}, {"event_type", q.EventType}, {"category", q.Category},
		{"namespace", q.Namespace}, {"resource", q.Resource}, {"resource_id", q.ResourceID}, {"client_id", q.ClientID},
	} {
		if p.val != "" {
			predicates = append(predicates, p.col+" = "+s.bind(whText, p.val))
		}
	}
	if q.PlatformEventsOnly {
		predicates = append(predicates, "org_id IS NULL")
	}
	if len(q.EventTypes) > 0 {
		var set []string
		for _, v := range q.EventTypes {
			set = append(set, s.bind(whText, v))
		}
		predicates = append(predicates, "event_type IN ("+strings.Join(set, ", ")+")")
	}
	if q.From != nil {
		predicates = append(predicates, "created_at >= "+s.bind(whInstant, q.From.UTC().Format(time.RFC3339Nano)))
	}
	if q.To != nil {
		predicates = append(predicates, "created_at <= "+s.bind(whInstant, q.To.UTC().Format(time.RFC3339Nano)))
	}
	if len(q.PayloadContains) > 0 {
		raw, err := json.Marshal(q.PayloadContains)
		if err != nil {
			return nil, fmt.Errorf("audit payload filter: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var object map[string]any
		if err := dec.Decode(&object); err != nil {
			return nil, err
		}
		predicates = append(predicates, s.contains("payload", object, 0))
	}
	return predicates, nil
}

// Compile JSON containment recursively, keeping keys and values out of SQL.
// Each required array element may match any element of the stored array.
func (s *warehouseAuditQuery) contains(expr string, v any, depth int) string {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		checks := []string{"JSON_TYPE(" + expr + ") = 'object'"}
		for _, key := range keys {
			checks = append(checks, s.contains(expr+"["+s.bind(whText, key)+"]", v[key], depth+1))
		}
		return "(" + strings.Join(checks, " AND ") + ")"
	case []any:
		checks := []string{"JSON_TYPE(" + expr + ") = 'array'"}
		item := fmt.Sprintf("element%d", depth)
		for _, value := range v {
			checks = append(checks, "EXISTS (SELECT 1 FROM UNNEST(JSON_QUERY_ARRAY("+expr+")) AS "+item+" WHERE "+s.contains(item, value, depth+1)+")")
		}
		return "(" + strings.Join(checks, " AND ") + ")"
	case nil:
		return "JSON_TYPE(" + expr + ") = 'null'"
	case json.Number:
		return "(JSON_TYPE(" + expr + ") = 'number' AND TO_JSON_STRING(" + expr + ") = TO_JSON_STRING(PARSE_JSON(" + s.bind(whText, v.String()) + ")))"
	case bool:
		return "(JSON_TYPE(" + expr + ") = 'boolean' AND JSON_VALUE(" + expr + ") = " + s.bind(whText, strconv.FormatBool(v)) + ")"
	case string:
		return "(JSON_TYPE(" + expr + ") = 'string' AND JSON_VALUE(" + expr + ") = " + s.bind(whText, v) + ")"
	default:
		panic("invalid decoded JSON value")
	}
}

func whereWarehouse(predicates []string) string {
	if len(predicates) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(predicates, " AND ")
}

// Each query returns one UTF-8 JSON column. BigQuery writes Arrow IPC schema
// and batches in separate gRPC frames; decode each batch without retaining
// other batches or reading past an RPC error.
func (r *WarehouseAuditReader) queryJSON(ctx context.Context, sql string, params []*wh.QueryParam, consume func(string) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := r.client.Query(ctx, &wh.QueryRequest{Sql: sql, Params: params, DefaultDataset: r.dataset, Arrow: true})
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	header := first.GetHeader()
	if header == nil || len(header.GetArrowIpcSchema()) == 0 {
		return errors.New("warehouse query did not return an Arrow schema")
	}
	for {
		part, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		batch := part.GetArrowBatch()
		if len(batch) == 0 {
			return errors.New("warehouse query returned an invalid batch")
		}
		reader, err := ipc.NewReader(io.MultiReader(bytes.NewReader(header.GetArrowIpcSchema()), bytes.NewReader(batch)))
		if err != nil {
			return err
		}
		err = consumeAuditBatch(reader, consume)
		reader.Release()
		if err != nil {
			return err
		}
	}
}

func consumeAuditBatch(reader *ipc.Reader, consume func(string) error) error {
	for reader.Next() {
		rec := reader.RecordBatch()
		if rec.NumCols() != 1 {
			return errors.New("warehouse audit result must have one column")
		}
		column := rec.Column(0)
		if column.DataType().ID() != arrow.STRING && column.DataType().ID() != arrow.LARGE_STRING {
			return fmt.Errorf("unexpected warehouse audit result type %s", column.DataType())
		}
		for i := 0; i < column.Len(); i++ {
			if column.IsNull(i) {
				return errors.New("null warehouse audit result")
			}
			if err := consume(column.ValueStr(i)); err != nil {
				return err
			}
		}
	}
	return reader.Err()
}

func (r *WarehouseAuditReader) QueryAuditLog(ctx context.Context, q business.AuditQuery) ([]business.AuditEntry, string, int32, error) {
	var sql warehouseAuditQuery
	filters, err := sql.predicates(q)
	if err != nil {
		return nil, "", 0, err
	}
	if q.PageToken != "" {
		at, id, err := decodeAuditCursor(q.PageToken)
		if err != nil {
			return nil, "", 0, err
		}
		timestamp := sql.bind(whInstant, at.UTC().Format(time.RFC3339Nano))
		filters = append(filters, "(created_at < "+timestamp+" OR (created_at = "+timestamp+" AND id < "+sql.bind(whText, id)+"))")
	}
	size := int64(q.PageSize)
	if size < 0 {
		return nil, "", 0, errors.New("negative audit page size")
	}
	if size == 0 {
		size = 50
	}
	query := `SELECT TO_JSON_STRING(STRUCT(id AS ID, event_type AS EventType, schema_version AS SchemaVersion,
 actor_id AS ActorID, actor_type AS ActorType, resource AS Resource, resource_id AS ResourceID,
 org_id AS OrgID, payload AS Payload, ip_address AS IPAddress, created_at AS CreatedAt,
 impersonated_by AS ImpersonatedBy, is_impersonated AS IsImpersonated, client_id AS ClientID))
 FROM audit_events_committed` + whereWarehouse(filters) + " ORDER BY created_at DESC, id DESC LIMIT " + sql.bind(whInt, strconv.FormatInt(size+1, 10))
	var events []business.AuditEntry
	err = r.queryJSON(ctx, query, sql.params, func(value string) error {
		var event business.AuditEntry
		if err := json.Unmarshal([]byte(value), &event); err != nil {
			return err
		}
		if (q.OrgID != "" && event.OrgID != q.OrgID) || (q.PlatformEventsOnly && event.OrgID != "") {
			return errors.New("warehouse returned an event outside the requested tenant")
		}
		events = append(events, event)
		return nil
	})
	if err != nil {
		return nil, "", 0, err
	}
	var token string
	if int64(len(events)) > size {
		events = events[:size]
		last := events[size-1]
		token = encodeAuditCursor(last.CreatedAt, last.ID)
	}
	return events, token, int32(len(events)), nil
}

var _ business.AuditLogReader = (*WarehouseAuditReader)(nil)

func (s *warehouseAuditQuery) dimension(dim, bucket string) string {
	if key, ok := strings.CutPrefix(dim, "payload:"); ok {
		return "COALESCE(JSON_VALUE(payload[" + s.bind(whText, key) + "]), '')"
	}
	switch dim {
	case "actor":
		return "COALESCE(actor_id, '')"
	case "category":
		return "COALESCE(category, 'unknown')"
	case "time":
		grain := "DAY"
		switch bucket {
		case "week":
			grain = "WEEK(MONDAY)"
		case "month":
			grain = "MONTH"
		}
		return "FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%S+00', TIMESTAMP_TRUNC(created_at, " + grain + ", 'UTC'), 'UTC')"
	default:
		return "event_type"
	}
}

func (s *warehouseAuditQuery) observation(m business.AuditMetric) string {
	if m.Op == "count" || m.Op == "" {
		return "*"
	}
	key, payload := strings.CutPrefix(m.Field, "payload:")
	if !payload {
		return m.Field
	} // Validate accepts only known distinct columns.
	v := "payload[" + s.bind(whText, key) + "]"
	if m.Op == "count_distinct" {
		return "JSON_VALUE(" + v + ")"
	}
	return "CASE WHEN JSON_TYPE(" + v + ") = 'number' OR (JSON_TYPE(" + v + ") = 'string' AND REGEXP_CONTAINS(JSON_VALUE(" + v + "), r'^-?[0-9]+(\\.[0-9]+)?$')) THEN SAFE_CAST(JSON_VALUE(" + v + ") AS FLOAT64) END"
}

func (r *WarehouseAuditReader) AggregateAuditLog(ctx context.Context, q business.AuditQuery, spec business.AuditAggregationSpec) ([]business.AuditAggregateBucket, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	var sql warehouseAuditQuery
	filters, err := sql.predicates(q)
	if err != nil {
		return nil, err
	}
	dims := spec.GroupBy
	if len(dims) == 0 {
		dims = []string{"event_type"}
	}
	var selectDims, dimNames []string
	for i, dim := range dims {
		alias := fmt.Sprintf("d%d", i)
		selectDims = append(selectDims, sql.dimension(dim, spec.Bucket)+" AS "+alias)
		dimNames = append(dimNames, alias)
	}
	cols := append([]string{}, selectDims...)
	for i, m := range spec.Metrics {
		if m.Op != "" && m.Op != "count" {
			cols = append(cols, sql.observation(m)+fmt.Sprintf(" AS v%d", i))
		}
	}
	query := "WITH inputs AS (SELECT " + strings.Join(cols, ", ") + " FROM audit_events_committed" + whereWarehouse(filters) + "), observations AS (SELECT *"
	var aggregates, metrics []string
	for i, m := range spec.Metrics {
		value := fmt.Sprintf("v%d", i)
		var aggregate, samples string
		switch m.Op {
		case "", "count":
			aggregate, samples = "COUNT(*)", "COUNT(*)"
		case "count_distinct":
			aggregate, samples = "COUNT(DISTINCT "+value+")", "COUNT("+value+")"
		case "percentile":
			// BigQuery requires a literal percentile in a window. This value
			// was validated as a finite fraction and is formatted from float64.
			if !(m.Percentile > 0 && m.Percentile <= 1) {
				return nil, errors.New("invalid percentile")
			}
			p := fmt.Sprintf("pctl%d", i)
			query += ", PERCENTILE_CONT(" + value + ", " + strconv.FormatFloat(m.Percentile, 'f', -1, 64) + ") OVER (PARTITION BY " + strings.Join(dimNames, ", ") + ") AS " + p
			aggregate, samples = "ANY_VALUE("+p+")", "COUNT("+value+")"
		case "sum", "avg", "min", "max":
			aggregate, samples = strings.ToUpper(m.Op)+"("+value+")", "COUNT("+value+")"
		default:
			return nil, fmt.Errorf("unsupported audit metric %q", m.Op)
		}
		aggregates = append(aggregates, fmt.Sprintf("%s AS m%d, %s AS s%d", aggregate, i, samples, i))
		metrics = append(metrics, fmt.Sprintf("STRUCT(CAST(m%d AS FLOAT64) AS value, s%d AS samples)", i, i))
	}
	query += " FROM inputs), grouped AS (SELECT " + strings.Join(dimNames, ", ") + ", COUNT(*) AS cnt"
	if len(aggregates) > 0 {
		query += ", " + strings.Join(aggregates, ", ")
	}
	query += " FROM observations GROUP BY " + strings.Join(dimNames, ", ") + ") SELECT TO_JSON_STRING(STRUCT([" + strings.Join(dimNames, ", ") + "] AS keys, cnt AS count"
	if len(metrics) > 0 {
		query += ", [" + strings.Join(metrics, ", ") + "] AS metrics"
	}
	query += ")) FROM grouped ORDER BY "
	if len(dims) != 1 || dims[0] != "time" {
		query += "cnt DESC, "
	}
	query += strings.Join(dimNames, ", ")
	var results []business.AuditAggregateBucket
	err = r.queryJSON(ctx, query, sql.params, func(value string) error {
		var row struct {
			Keys    []string
			Count   int64
			Metrics []struct {
				Value   *float64
				Samples int64
			}
		}
		if err := json.Unmarshal([]byte(value), &row); err != nil {
			return err
		}
		if len(row.Keys) != len(dims) || len(row.Metrics) != len(spec.Metrics) {
			return errors.New("invalid warehouse aggregate result")
		}
		bucket := business.AuditAggregateBucket{Key: row.Keys[0], Keys: row.Keys, Count: row.Count, Metrics: map[string]float64{}, Samples: map[string]int64{}}
		for i, m := range row.Metrics {
			alias := spec.Metrics[i].ResolvedAlias()
			bucket.Samples[alias] = m.Samples
			if m.Value != nil && m.Samples > 0 {
				bucket.Metrics[alias] = *m.Value
			}
		}
		for _, d := range spec.Derived {
			num, ok := bucket.Metrics[d.Numerator]
			den := bucket.Metrics[d.Denominator]
			if ok && den != 0 {
				bucket.Metrics[d.Alias] = num / den
			}
		}
		results = append(results, bucket)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}
