package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	agenttesting "github.com/codefly-dev/core/agents/testing"

	wooltel "github.com/codefly-dev/core/wool/otel"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	collectormetricsv1 "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

type authMetricCapture struct {
	collectormetricsv1.UnimplementedMetricsServiceServer
	requests chan *collectormetricsv1.ExportMetricsServiceRequest
}

func (c *authMetricCapture) Export(
	_ context.Context,
	request *collectormetricsv1.ExportMetricsServiceRequest,
) (*collectormetricsv1.ExportMetricsServiceResponse, error) {
	c.requests <- request
	return &collectormetricsv1.ExportMetricsServiceResponse{}, nil
}

func TestAuthGatewayTelemetryExportsGatewayAndGRPCRED(t *testing.T) {
	endpoint, capture := startAuthMetricCapture(t)
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.instance.id=auth-test-instance")
	t.Setenv("OTEL_SERVICE_NAME", "named-by-the-platform")
	previousMeterProvider := otel.GetMeterProvider()
	collectorAt(t, "http", endpoint)
	metrics, err := enableOTELMetrics(t.Context())
	require.NoError(t, err)
	require.NotNil(t, metrics)
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, metrics.Shutdown(shutdownCtx))
		otel.SetMeterProvider(previousMeterProvider)
	})

	recordAuthGRPCRequests(t)
	httpServer := startInstrumentedGateway(t, metrics)
	require.Equal(t, http.StatusOK, getStatus(t, httpServer.URL+"/health"))
	require.Equal(t, http.StatusOK, getStatus(t, httpServer.URL+"/health"))
	require.Equal(t, http.StatusNotFound, getStatus(t, httpServer.URL+"/missing"))
	runtime.GC()

	require.NoError(t, metrics.provider.ForceFlush(t.Context()))
	request := receiveAuthMetrics(t, capture.requests)
	require.Equal(t, "auth-test-instance", authResourceAttribute(request, "service.instance.id"))
	require.Equal(t, "named-by-the-platform", authResourceAttribute(request, "service.name"))
	metricNames := authExportedMetricNames(request)
	require.Contains(t, metricNames, "go.goroutine.count")
	require.Contains(t, metricNames, "go.gc.cycle.count")
	require.Contains(t, metricNames, "go.gc.pause.cpu_time")
	require.Positive(t, authInt64SumValue(request, "go.gc.cycle.count"))
	require.Positive(t, authFloat64SumValue(request, "go.gc.pause.cpu_time"))

	grpcCounts := authStringAttributeCounts(request, "rpc.server.call.duration", "rpc.response.status_code")
	require.Equal(t, uint64(2), grpcCounts["OK"])
	require.Equal(t, uint64(1), grpcCounts["NOT_FOUND"])

	require.Equal(t, uint64(3), authMetricCount(request, "http.server.request.duration"))
	httpStatuses := authIntAttributeCounts(request, "http.server.request.duration", "http.response.status_code")
	require.Equal(t, uint64(1), httpStatuses[http.StatusNotFound])
	httpRoutes := authStringAttributeCounts(request, "http.server.request.duration", "http.route")
	require.Equal(t, uint64(2), httpRoutes["/health"])
}

// Metrics leave by OTLP push alone: the gateway's listener serves its own routes
// and no scrape endpoint, whether or not telemetry is on.
func TestGatewayHandlerHasNoMetricsRoute(t *testing.T) {
	matcher := NewRouteMatcher([]*RouteEntry{{
		Service: "self",
		Method:  http.MethodGet,
		Path:    "/health",
	}}, nil)
	gateway := NewGateway(nil, matcher, nil, nil, newFakeSolutionRegistry(), newFakeClientRegistry())

	for name, metrics := range map[string]*otelMetrics{
		"telemetry disabled": nil,
		"telemetry enabled":  {},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			newGatewayHTTPHandler(gateway, metrics).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			require.Equal(t, http.StatusNotFound, recorder.Code)
		})
	}
}

func authInt64SumValue(request *collectormetricsv1.ExportMetricsServiceRequest, name string) int64 {
	var value int64
	for _, resourceMetrics := range request.GetResourceMetrics() {
		for _, scopeMetrics := range resourceMetrics.GetScopeMetrics() {
			for _, metric := range scopeMetrics.GetMetrics() {
				if metric.GetName() == name {
					for _, point := range metric.GetSum().GetDataPoints() {
						value += point.GetAsInt()
					}
				}
			}
		}
	}
	return value
}

func authFloat64SumValue(request *collectormetricsv1.ExportMetricsServiceRequest, name string) float64 {
	var value float64
	for _, resourceMetrics := range request.GetResourceMetrics() {
		for _, scopeMetrics := range resourceMetrics.GetScopeMetrics() {
			for _, metric := range scopeMetrics.GetMetrics() {
				if metric.GetName() == name {
					for _, point := range metric.GetSum().GetDataPoints() {
						value += point.GetAsDouble()
					}
				}
			}
		}
	}
	return value
}

// The exporter reads its transport off the URL's scheme, so an https:// URL is
// TLS and cannot talk to a plaintext receiver. A constant WithInsecure() would
// have let it.
func TestEnableOTELMetricsDerivesTransportFromTheURLScheme(t *testing.T) {
	endpoint, capture := startAuthMetricCapture(t)
	previousMeterProvider := otel.GetMeterProvider()
	collectorAt(t, "https", endpoint)
	metrics, err := enableOTELMetrics(t.Context())
	require.NoError(t, err)
	require.NotNil(t, metrics)
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = metrics.Shutdown(shutdownCtx) // the flush it attempts is the failure under test
		otel.SetMeterProvider(previousMeterProvider)
	})

	flushCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.Error(t, metrics.provider.ForceFlush(flushCtx), "a TLS client cannot export to a plaintext receiver")
	select {
	case <-capture.requests:
		t.Fatal("an https:// destination reached a plaintext receiver")
	default:
	}
}

// A process with no collector configured builds no exporter: an
// otlpmetricgrpc exporter with nothing configured dials its own default,
// the default loopback collector, so the call refuses instead.
func TestEnableOTELMetricsRefusesWithoutAnEndpoint(t *testing.T) {
	for name, value := range map[string]string{"unset": "", "blank": "   "} {
		t.Run(name, func(t *testing.T) {
			isolateOTLPEnvironment(t)
			t.Setenv(otlpEndpointVariable, value)
			metrics, err := enableOTELMetrics(t.Context())
			require.ErrorContains(t, err, "no "+otlpEndpointVariable)
			require.Nil(t, metrics)
		})
	}
}

// The exporter reads the variable only as an http:// or https:// URL. Any other
// form keeps its default loopback collector without a word, so it is refused here,
// and the refusal does not echo the value, which may carry credentials.
func TestEnableOTELMetricsRefusesAnEndpointTheExporterCannotRead(t *testing.T) {
	for _, value := range []string{"collector.example:4317", "ftp://collector.example:4317", "://bad", "secret-user:secret-pass@collector.example:4317"} {
		isolateOTLPEnvironment(t)
		t.Setenv(otlpEndpointVariable, value)
		metrics, err := enableOTELMetrics(t.Context())
		require.ErrorContains(t, err, "http:// or https://", value)
		require.NotContains(t, err.Error(), "secret-pass")
		require.Nil(t, metrics)
	}
}

// A resource that cannot be built fails the whole call, and the call builds it
// before it creates the exporter: there is no exporter, and so no client
// connection, left running behind the failure.
func TestEnableOTELMetricsFailsWhenTheResourceCannotBeBuilt(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "an-attribute-with-no-value")
	endpoint, _ := startAuthMetricCapture(t)
	collectorAt(t, "http", endpoint)
	metrics, err := enableOTELMetrics(t.Context())
	require.Error(t, err)
	require.Nil(t, metrics)
}

func startAuthMetricCapture(t *testing.T) (string, *authMetricCapture) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	capture := &authMetricCapture{requests: make(chan *collectormetricsv1.ExportMetricsServiceRequest, 4)}
	server := grpc.NewServer()
	collectormetricsv1.RegisterMetricsServiceServer(server, capture)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener.Addr().String(), capture
}

func recordAuthGRPCRequests(t *testing.T) {
	t.Helper()
	connection := agenttesting.GRPCConnection(t, func(server grpc.ServiceRegistrar) {
		healthServer := health.NewServer()
		healthServer.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
		healthv1.RegisterHealthServer(server, healthServer)
	}, wooltel.GRPCServerOptions()...)
	client := healthv1.NewHealthClient(connection)
	for range 2 {
		_, err := client.Check(t.Context(), &healthv1.HealthCheckRequest{})
		require.NoError(t, err)
	}
	_, err := client.Check(t.Context(), &healthv1.HealthCheckRequest{Service: "missing"})
	require.Equal(t, codes.NotFound, status.Code(err))
}

func startInstrumentedGateway(t *testing.T, metrics *otelMetrics) *httptest.Server {
	t.Helper()
	matcher := NewRouteMatcher([]*RouteEntry{{
		Service: "self",
		Method:  http.MethodGet,
		Path:    "/health",
	}}, nil)
	gateway := NewGateway(nil, matcher, nil, nil, newFakeSolutionRegistry(), newFakeClientRegistry())
	server := httptest.NewServer(newGatewayHTTPHandler(gateway, metrics))
	t.Cleanup(server.Close)
	return server
}

func getStatus(t *testing.T, url string) int {
	t.Helper()
	response, err := http.Get(url)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	return response.StatusCode
}

func receiveAuthMetrics(
	t *testing.T,
	requests <-chan *collectormetricsv1.ExportMetricsServiceRequest,
) *collectormetricsv1.ExportMetricsServiceRequest {
	t.Helper()
	select {
	case request := <-requests:
		return request
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for OTLP metrics")
		return nil
	}
}

func authResourceAttribute(request *collectormetricsv1.ExportMetricsServiceRequest, key string) string {
	for _, resourceMetrics := range request.GetResourceMetrics() {
		for _, attr := range resourceMetrics.GetResource().GetAttributes() {
			if attr.GetKey() == key {
				return attr.GetValue().GetStringValue()
			}
		}
	}
	return ""
}

func authExportedMetricNames(request *collectormetricsv1.ExportMetricsServiceRequest) map[string]bool {
	names := make(map[string]bool)
	for _, resourceMetrics := range request.GetResourceMetrics() {
		for _, scopeMetrics := range resourceMetrics.GetScopeMetrics() {
			for _, metric := range scopeMetrics.GetMetrics() {
				names[metric.GetName()] = true
			}
		}
	}
	return names
}

func authMetricCount(request *collectormetricsv1.ExportMetricsServiceRequest, name string) uint64 {
	var count uint64
	for _, point := range authHistogramPoints(request, name) {
		count += point.GetCount()
	}
	return count
}

func authStringAttributeCounts(
	request *collectormetricsv1.ExportMetricsServiceRequest,
	name string,
	attributeKey string,
) map[string]uint64 {
	counts := make(map[string]uint64)
	for _, point := range authHistogramPoints(request, name) {
		for _, attr := range point.GetAttributes() {
			if attr.GetKey() == attributeKey {
				counts[attr.GetValue().GetStringValue()] += point.GetCount()
			}
		}
	}
	return counts
}

func authIntAttributeCounts(
	request *collectormetricsv1.ExportMetricsServiceRequest,
	name string,
	attributeKey string,
) map[int]uint64 {
	counts := make(map[int]uint64)
	for _, point := range authHistogramPoints(request, name) {
		for _, attr := range point.GetAttributes() {
			if attr.GetKey() == attributeKey {
				counts[int(attr.GetValue().GetIntValue())] += point.GetCount()
			}
		}
	}
	return counts
}

func authHistogramPoints(
	request *collectormetricsv1.ExportMetricsServiceRequest,
	name string,
) []*metricsv1.HistogramDataPoint {
	var points []*metricsv1.HistogramDataPoint
	for _, resourceMetrics := range request.GetResourceMetrics() {
		for _, scopeMetrics := range resourceMetrics.GetScopeMetrics() {
			for _, metric := range scopeMetrics.GetMetrics() {
				if metric.GetName() == name {
					points = append(points, metric.GetHistogram().GetDataPoints()...)
				}
			}
		}
	}
	return points
}
