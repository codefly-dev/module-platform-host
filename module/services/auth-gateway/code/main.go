package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"github.com/codefly-dev/core/standards"
	wooltel "github.com/codefly-dev/core/wool/otel"
	"github.com/codefly-dev/module-platform-host/module/frontendpayload"
	codefly "github.com/codefly-dev/sdk-go"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/reflection"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	_, err := codefly.Init(ctx)
	if err != nil {
		panic(fmt.Sprintf("codefly init failed: %v", err))
	}

	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := codefly.ShutdownTelemetry(shutdownCtx); err != nil {
			log.Printf("shutdown: OTEL tracing: %v", err)
		}
	}()

	// Refuse before anything is served: a deployed gateway holding a shipped
	// placeholder, or a perimeter credential too short to be one, decides
	// perimeter membership on a published value.
	if err := requirePerimeterCredentials(codefly.IsLocal()); err != nil {
		panic(err.Error())
	}
	solutionApps, err := configuredSolutionApps()
	if err != nil {
		panic(err)
	}

	grpcNetwork, err := codefly.For(ctx).Endpoint("grpc").API(standards.GRPC).ResolveNetworkInstance()
	if err != nil || grpcNetwork == nil || grpcNetwork.Port == 0 {
		panic(fmt.Sprintf("Codefly gRPC endpoint is unavailable: %v", err))
	}
	grpcPort := grpcNetwork.Port
	var httpPort uint16
	httpNet, httpNetErr := codefly.For(ctx).Endpoint("rest").API(standards.REST).ResolveNetworkInstance()
	if httpNetErr != nil || httpNet == nil {
		panic(fmt.Sprintf("Codefly REST endpoint is unavailable: %v", httpNetErr))
	}
	httpPort = httpNet.Port
	// The workload endpoint is where composed workloads reach this gateway:
	// plain HTTP on a port of its own, admitted by the cell's mesh from
	// composed workloads alone (and bound beside the rest of a native run),
	// serving the full handler. The module credential exchanges are served
	// there and nowhere else, so a gateway that cannot resolve it does not
	// start. Its port is Codefly's, like the two above.
	workloadNet, err := codefly.For(ctx).Endpoint("workload").API("http").ResolveNetworkInstance()
	if err != nil || workloadNet == nil || workloadNet.Port == 0 {
		panic(fmt.Sprintf("Codefly workload endpoint is unavailable: %v", err))
	}
	workloadPort := workloadNet.Port
	var otelMetricProvider *otelMetrics
	if otlpEndpointConfigured() {
		otelMetricProvider, err = enableOTELMetrics(ctx)
		if err != nil {
			log.Printf("OTEL metrics exporter could not be built; service continues without metrics export: %v", err)
		}
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if otelMetricProvider != nil {
			if err := otelMetricProvider.Shutdown(shutdownCtx); err != nil {
				log.Printf("shutdown: OTEL metrics: %v", err)
			}
		}
	}()

	// Upstream HTTP URLs used by the gateway listener.
	apiRestNet := codefly.For(ctx).Service("accounts").API("rest").NetworkInstance()
	if apiRestNet == nil {
		panic("accounts private REST/internal-gRPC endpoint not available")
	}
	internalAPIConn, apiHTTPURL, err := dialAccountsEndpoint(ctx, apiRestNet.Address)
	if err != nil {
		panic(fmt.Sprintf("accounts private REST/internal-gRPC endpoint: %v", err))
	}
	defer func() { _ = internalAPIConn.Close() }()

	// The authority interface accounts implements, on its Connect listener,
	// which serves the interface over gRPC too: what the hop asks (Check,
	// RegisterAdmissionKey) and what a browser's module call is issued from
	// (Issue). Dialled under the same transport rule every module dials it by.
	apiConnectNet := codefly.For(ctx).Service("accounts").API("connect").NetworkInstance()
	if apiConnectNet == nil {
		panic("accounts' connect endpoint is not available: the hop asks the authority interface there")
	}
	authorityConn, apiConnectURL, err := dialAccountsEndpoint(ctx, apiConnectNet.Address)
	if err != nil {
		panic(fmt.Sprintf("accounts' authority interface: %v", err))
	}
	defer func() { _ = authorityConn.Close() }()
	// What the hop's front door refuses itself is recorded in accounts'
	// journal, over the internal connection, with the cluster-internal
	// credential ext_authz presents too.
	hopRole, front, err := standHop(ctx, authorityConn, &accountsHopRefusals{conn: internalAPIConn, internalToken: workspaceEnv("internal-auth", "CODEFLY_INTERNAL_TOKEN")})
	if err != nil {
		panic(fmt.Sprintf("hop: %v", err))
	}
	if front != nil {
		defer front.Close()
	}
	stopHop, err := serveHop(ctx, front)
	if err != nil {
		panic(err.Error())
	}

	// Access-token verification keys come from the JWKS accounts publishes on
	// the endpoint Codefly discovery resolved above, re-read by kid so an
	// overlapping key pair verifies without a restart. Acquisition is lazy and
	// retried: accounts being unreachable now leaves the gateway not-ready, not
	// permanently unable to authenticate.
	accessKeySet := newAccessJWKS(apiHTTPURL)
	go keepAccessKeysWarm(ctx, accessKeySet)

	authz := NewExtAuthz(internalAPIConn, accessKeySet)

	redisURL, redisErr := codefly.For(ctx).Service("cache").Secret("redis", "connection")
	if redisErr != nil || redisURL == "" {
		redisURL = os.Getenv("REDIS_URL")
	}
	// Enforce access-token revocation on the gateway hot path: consult the same
	// Redis revocation set accounts writes on logout / admin session-kill,
	// fronted by a short-TTL local cache so the browser path avoids a
	// per-request store round-trip.
	revocationTTL, err := revocationCacheTTL()
	if err != nil {
		panic(err)
	}
	rev, err := newRevoker(redisURL, revocationTTL, codefly.IsLocal())
	if err != nil {
		panic(fmt.Sprintf("configure access-token revocation: %v", err))
	}
	authz.SetRevoker(rev)

	var grpcOptions []grpc.ServerOption
	if otelMetricProvider != nil {
		grpcOptions = append(grpcOptions, wooltel.GRPCServerOptions()...)
	}
	grpcServer := grpc.NewServer(grpcOptions...)
	authv3.RegisterAuthorizationServer(grpcServer, authz)
	// Server reflection enumerates every registered service and message for any
	// unauthenticated caller — a discovery aid in dev, needless attack surface
	// in a deployed environment. Register it only when running locally.
	if codefly.IsLocal() {
		reflection.Register(grpcServer)
	}

	grpcLis, err := net.Listen("tcp", fmt.Sprintf(":%d", grpcPort))
	if err != nil {
		panic(fmt.Sprintf("failed to listen on grpc port: %v", err))
	}

	fmt.Printf("auth-gateway gRPC (ext_authz) listening on :%d (api: %s, jwks: %s)\n",
		grpcPort, internalAPIConn.Target(), apiHTTPURL+accountsJWKSPath)

	// Load generated descriptor REST routes plus explicit YAML extensions.
	routingDir := DefaultRoutingDir()
	restEntries, err := LoadAllRESTRoutes(ctx, routingDir)
	if err != nil {
		panic(fmt.Sprintf("failed to load routes from %s: %v", routingDir, err))
	}
	restEntries = append(restEntries,
		&RouteEntry{Service: "self", Method: http.MethodGet, Path: "/health"},
		&RouteEntry{Service: "self", Method: http.MethodGet, Path: "/healthz"},
		&RouteEntry{Service: "self", Method: http.MethodGet, Path: "/ready"},
	)
	// Load descriptor- and policy-derived Connect paths from the checked,
	// generated gateway route catalog.
	connectEntries, err := LoadConnectRoutesFromCatalog()
	if err != nil {
		panic(fmt.Sprintf("failed to load generated Connect routes: %v", err))
	}
	matcher := NewRouteMatcher(restEntries, connectEntries)
	routeEntries := append(restEntries, connectEntries...)

	// Private HTTP API gateway listener behind the frontend product entry.
	var httpServer, workloadServer *http.Server
	var rateLimiter *RateLimiter
	if httpPort > 0 {
		// Build upstream map from codefly network mappings.
		// REST and Connect live on different ports of the api binary, so they
		// get distinct upstream keys matching the Service field on RouteEntry.
		upstreams := make(map[string]*url.URL)
		if apiHTTPURL != "" {
			upstreams["accounts"] = MustURL(apiHTTPURL)
		}
		if apiConnectURL != "" {
			upstreams["accounts_connect"] = MustURL(apiConnectURL)
		}
		if err := addArtifactUpstreams(ctx, matcher, upstreams, func(ctx context.Context, requirement routeArtifactUpstream) (*url.URL, error) {
			network, err := codefly.For(ctx).
				Module(requirement.Module).
				Service(requirement.Service).
				Endpoint(requirement.Endpoint).
				API(requirement.API).
				ResolveNetworkInstance()
			if err != nil {
				return nil, err
			}
			host := network.Host
			if host == "" {
				host = net.JoinHostPort(network.Hostname, strconv.Itoa(int(network.Port)))
			}
			if host == "" {
				return nil, fmt.Errorf("resolved endpoint has no host")
			}
			return &url.URL{Scheme: "http", Host: host}, nil
		}); err != nil {
			panic(fmt.Sprintf("resolve runtime route upstreams: %v", err))
		}
		authenticationAttemptLimit, err := configuredAuthenticationAttemptLimit()
		if err != nil {
			panic(err)
		}
		// A malformed OR empty TRUSTED_PROXY_CIDRS fails boot on a deployed
		// runtime rather than silently collapsing every bucket onto the frontend's
		// pod address.
		if err := requireProxyTrust(workspaceEnv("gateway", "TRUSTED_PROXY_CIDRS"), codefly.IsLocal()); err != nil {
			panic(err.Error())
		}
		// One budget per signed-in person (or anonymous client address), under
		// one ceiling per organization; the stricter MFA budget is configured
		// separately.
		personLimit, organizationLimit, err := configuredRateLimits()
		if err != nil {
			panic(err)
		}
		rateLimiter, err = NewRateLimiter(personLimit,
			WithOrganizationLimit(organizationLimit),
			WithRedisURL(redisURL),
			WithAuthenticationAttemptLimit(authenticationAttemptLimit),
			WithInProcessBackendAllowed(codefly.IsLocal()),
		)
		if err != nil {
			panic(fmt.Sprintf("configure rate limiting: %v", err))
		}
		// The durable solution registry lives in accounts and is reached over the
		// same internal connection as the other brokered internal calls. The
		// reconcile loop rebuilds this replica's routing cache from it — once at
		// startup, so a restart recovers registrations without anyone
		// re-registering, then on its interval so a registration made against
		// another replica converges here.
		solutionRegistry := &accountsSolutionRegistry{conn: internalAPIConn, internalToken: authz.internalToken}
		// The registered-client registry is reached the same way. Its reconcile
		// loop is what lets a client added to the deployment's configuration
		// reach this replica without restarting it.
		clientRegistry := &accountsClientRegistry{conn: internalAPIConn, internalToken: authz.internalToken}
		gateway := NewGateway(authz, matcher, upstreams, rateLimiter, solutionRegistry, clientRegistry)
		gateway.hop = hopRole
		gateway.solutionApps = solutionApps
		// What a solution receives in place of a person's session is the
		// authority's Issue for that session at the solution, asked over the
		// same connection the hop asks on.
		gateway.personContexts = newPersonContexts(authorityConn)
		frontendSource, err := frontendpayload.Configure(ctx, codefly.For(ctx), codefly.IsLocal(), os.Getenv("KUBERNETES_SERVICE_HOST") != "")
		if err != nil {
			panic(err)
		}
		gateway.solutions.frontendSource = frontendSource
		go gateway.runInstallationJobs(ctx, apiHTTPURL)
		// The per-viewer solution entitlement read (#949), over the same internal
		// connection. It is not a cache: the answer is per viewer and must not
		// outlive a revoke, so every request asks.
		gateway.solutionEntitlements = &accountsSolutionEntitlements{conn: internalAPIConn, internalToken: authz.internalToken}
		go gateway.solutions.reconcile(ctx)
		go gateway.clients.reconcile(ctx)
		gateway.workContext = newWorkContextVerifier(authorityv1.NewAuthorityServiceClient(authorityConn))
		go warmWorkContextKeys(ctx, gateway.workContext)
		httpServer = &http.Server{
			Addr:    fmt.Sprintf(":%d", httpPort),
			Handler: newGatewayHTTPHandler(gateway, otelMetricProvider),
			// Bound the request and idle phases so a slow client cannot pin a
			// connection indefinitely (slowloris). WriteTimeout is deliberately
			// left unset: the gateway proxies server-streaming Connect RPCs
			// (DelegationService/WaitForDelegation holds the response open for up
			// to its request timeout, ~5 min by default), and a finite
			// WriteTimeout bounds the whole response and would sever the stream.
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20, // 1 MiB
		}
		// The same handler on the workload port, marked so the module credential
		// exchanges know they are on it; the same bounds as the public server.
		workloadHandler := workloadListener(httpServer.Handler)
		if !codefly.IsLocal() {
			workloadHandler, err = authenticatedWorkloadListener(httpServer.Handler,
				workspaceEnv("gateway", "WORKLOAD_PRESENTER_PRINCIPAL"))
			if err != nil {
				panic(fmt.Sprintf("gateway/WORKLOAD_PRESENTER_PRINCIPAL: %v", err))
			}
		}
		workloadServer = &http.Server{
			Addr:              fmt.Sprintf(":%d", workloadPort),
			Handler:           workloadHandler,
			ReadHeaderTimeout: httpServer.ReadHeaderTimeout, ReadTimeout: httpServer.ReadTimeout,
			IdleTimeout: httpServer.IdleTimeout, MaxHeaderBytes: httpServer.MaxHeaderBytes,
		}
		go func() {
			fmt.Printf("auth-gateway workload endpoint (HTTP) listening on :%d\n", workloadPort)
			if err := workloadServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("workload server: %v", err)
				stop()
			}
		}()
		go func() {
			fmt.Printf("auth-gateway API gateway (HTTP) listening on :%d (api: %s, routes: %d)\n",
				httpPort, apiHTTPURL, len(routeEntries))
			if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "gateway http server error: %v\n", err)
			}
		}()
	}

	go func() {
		<-ctx.Done()
		log.Println("shutdown: signal received, draining connections...")

		// 1. Stop accepting new HTTP connections and drain existing ones (30s).
		if httpServer != nil {
			log.Println("shutdown: draining HTTP gateway connections (30s timeout)...")
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := httpServer.Shutdown(drainCtx); err != nil {
				log.Printf("shutdown: HTTP gateway drain error: %v", err)
			} else {
				log.Println("shutdown: HTTP gateway drained")
			}
			drainCancel()
		}

		if workloadServer != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := workloadServer.Shutdown(drainCtx); err != nil {
				log.Printf("shutdown: workload drain: %v", err)
			}
			drainCancel()
		}

		stopHop()

		// 2. Gracefully stop gRPC server (finishes in-flight RPCs).
		log.Println("shutdown: stopping gRPC server...")
		grpcServer.GracefulStop()
		log.Println("shutdown: gRPC server stopped")

		// 3. Stop rate limiter cleanup goroutine and close Redis if open.
		if rateLimiter != nil {
			log.Println("shutdown: stopping rate limiter...")
			rateLimiter.Stop()
			log.Println("shutdown: rate limiter stopped")
		}

		log.Println("shutdown: complete")
	}()

	if err := grpcServer.Serve(grpcLis); err != nil {
		fmt.Fprintf(os.Stderr, "grpc server error: %v\n", err)
	}
}

type routeArtifactResolver func(context.Context, routeArtifactUpstream) (*url.URL, error)

func addArtifactUpstreams(
	ctx context.Context,
	matcher *RouteMatcher,
	upstreams map[string]*url.URL,
	resolve routeArtifactResolver,
) error {
	for _, requirement := range matcher.RequiredArtifactUpstreams() {
		if _, exists := upstreams[requirement.Key]; exists {
			continue
		}
		upstream, err := resolve(ctx, requirement)
		if err != nil {
			return fmt.Errorf(
				"resolve %s for %s/%s endpoint %s api %s: %w",
				requirement.Key,
				requirement.Module,
				requirement.Service,
				requirement.Endpoint,
				requirement.API,
				err,
			)
		}
		if upstream == nil || upstream.Scheme == "" || upstream.Host == "" {
			return fmt.Errorf("resolve %s returned an incomplete URL", requirement.Key)
		}
		upstreams[requirement.Key] = upstream
	}
	return nil
}

func configuredSolutionApps() (bool, error) {
	if os.Getenv("CODEFLY_HOST_SOLUTION_APPS") != "1" {
		return false, nil
	}
	if !codefly.IsLocal() || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return false, fmt.Errorf("solution apps are restricted to native local runs")
	}
	return true, nil
}

func canonicalPublicOrigin(candidate string) (string, error) {
	candidate = strings.TrimSpace(candidate)
	parsed, err := url.Parse(candidate)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return "", fmt.Errorf("expected an absolute URL, got %q", candidate)
	}
	if parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" ||
		parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("expected an exact origin, got %q", candidate)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("expected an HTTP(S) origin, got %q", candidate)
	}
	return strings.TrimSuffix(candidate, "/"), nil
}

// configuredRateLimits reads the two general budgets from the `gateway`
// configuration group: what one caller may ask in a minute, and the ceiling an
// organization's callers count under together. Unset, each is its default. A
// ceiling below one caller's budget would refuse a single person at the
// organization's limit before their own, so it is a configuration error and the
// gateway does not start on it.
func configuredRateLimits() (person, organization int, err error) {
	read := func(key, raw string, fallback int) (int, error) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return fallback, nil
		}
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 {
			return 0, fmt.Errorf("%s must be a positive integer", key)
		}
		return limit, nil
	}
	if person, err = read("RATE_LIMIT_PER_PERSON_PER_MINUTE",
		workspaceEnv("gateway", "RATE_LIMIT_PER_PERSON_PER_MINUTE"), personRateLimitPerMinute); err != nil {
		return 0, 0, err
	}
	if organization, err = read("RATE_LIMIT_PER_ORGANIZATION_PER_MINUTE",
		workspaceEnv("gateway", "RATE_LIMIT_PER_ORGANIZATION_PER_MINUTE"), organizationRateLimitPerMinute); err != nil {
		return 0, 0, err
	}
	if organization < person {
		return 0, 0, fmt.Errorf("RATE_LIMIT_PER_ORGANIZATION_PER_MINUTE (%d) is below RATE_LIMIT_PER_PERSON_PER_MINUTE (%d): the organization's ceiling is what its people share", organization, person)
	}
	return person, organization, nil
}

func configuredAuthenticationAttemptLimit() (int, error) {
	raw := strings.TrimSpace(workspaceEnv("security", "MFA_COMPLETION_RATE_LIMIT_PER_MINUTE"))
	if raw == "" {
		return authenticationAttemptLimitPerMinute, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 || limit > 1000 {
		return 0, fmt.Errorf("MFA_COMPLETION_RATE_LIMIT_PER_MINUTE must be an integer between 1 and 1000")
	}
	return limit, nil
}

// warmWorkContextKeys pulls the published JWKS shortly after boot so the first
// Work Context request verifies from a warm cache instead of racing the first
// fetch. It runs in the background (see caller): accounts may still be starting,
// so it retries briefly, and a persistent failure is logged rather than fatal —
// per-request verification lazily refreshes and still fails closed, and requests
// without a Work Context are unaffected either way. The retry loop honors ctx so
// shutdown interrupts it promptly.
func warmWorkContextKeys(ctx context.Context, verifier *workContextVerifier) {
	var err error
	for i := 0; i < 30; i++ {
		if err = verifier.Refresh(ctx); err == nil {
			log.Printf("Work Context verification keys warmed from Authority.Keys")
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	log.Printf("WARNING: could not warm Work Context keys: %v (presented Work Contexts fail closed until keys load)", err)
}

// dialAccountsEndpoint uses the admitted transport for both faces of the resolved endpoint.
func dialAccountsEndpoint(ctx context.Context, address string) (*grpc.ClientConn, string, error) {
	target, transport, err := host.Endpoint(ctx, address)
	if err != nil {
		return nil, "", err
	}
	conn, err := grpc.NewClient(target, host.DialOptions(transport)...)
	if err != nil {
		return nil, "", err
	}
	return conn, admittedHTTPOrigin(target, transport), nil
}

// admittedHTTPOrigin uses the same transport for the HTTP and gRPC faces of
// each SDK-selected Accounts endpoint.
func admittedHTTPOrigin(target string, transport credentials.TransportCredentials) string {
	if transport.Info().SecurityProtocol == "tls" {
		return "https://" + target
	}
	return "http://" + target
}
