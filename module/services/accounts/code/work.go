package main

import (
	"accounts/fixtures"
	"accounts/pkg/abuse"
	"accounts/pkg/adapters"
	"accounts/pkg/analytics"
	"accounts/pkg/auth"
	devvalidator "accounts/pkg/auth/dev"
	ed25519minter "accounts/pkg/auth/ed25519"
	"accounts/pkg/auth/headerjwt"
	"accounts/pkg/auth/oidc"
	pgauth "accounts/pkg/auth/pg"
	workosauth "accounts/pkg/auth/workos"
	"accounts/pkg/billing"
	pgbilling "accounts/pkg/billing/pg"
	"accounts/pkg/business"
	"accounts/pkg/datasource"
	"accounts/pkg/datasource/apisource"
	"accounts/pkg/datasource/objectstore"
	"accounts/pkg/email"
	"accounts/pkg/eventcatalog"
	"accounts/pkg/githubconnector"
	"accounts/pkg/infra"
	"accounts/pkg/jobs"
	"accounts/pkg/keyservice"
	"accounts/pkg/membership"
	"accounts/pkg/meshtransport"
	"accounts/pkg/metrics"
	"accounts/pkg/permissionsplugin"
	"accounts/pkg/redisstate"
	"context"
	ed25519core "crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/wool"
	"github.com/codefly-dev/module-platform-host/module/frontendpayload"
	codefly "github.com/codefly-dev/sdk-go"
	storagev1 "github.com/codefly-dev/service-object-storage/gen/codefly/storage/v1"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	otelmetric "go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"
)

func init() {
	WithWork(doWork)
}

func doWork(ctx context.Context) (clean Clean, err error) {
	var otelMetricProvider *otelMetrics
	// SDK Init owns tracing. Stop telemetry exporters on startup errors too,
	// before a normal cleanup function can be returned.
	defer func() {
		if err != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if otelMetricProvider != nil {
				_ = otelMetricProvider.Shutdown(shutdownCtx)
			}
			_ = codefly.ShutdownTelemetry(shutdownCtx)
		}
	}()
	// `app diagnose …` answers and exits; it never starts the service.
	if code, ran := runRequestedDiagnostic(os.Args[1:]); ran {
		os.Exit(code)
	}
	// Configuration this process cannot run without is checked before any
	// dependency is touched. It used to be checked deep in the startup, after
	// the database and Vault were already up, which meant a missing value cost
	// a full bring-up before anyone was told — and made the check unreachable
	// from a test without standing both of those up, so deleting the call
	// site was invisible.
	if err := requireStartupConfiguration(ctx, codefly.IsLocal()); err != nil {
		return nil, err
	}
	w := wool.Get(ctx).In("doWork")
	measurementPack, err := metrics.DefaultSeedBundle()
	if err != nil {
		return nil, fmt.Errorf("load measurement seed pack: %w", err)
	}
	w.Info(
		"measurement seed pack loaded",
		wool.Field("dashboard.version", measurementPack.DashboardPack.Version),
		wool.Field("slo.version", measurementPack.SLOPack.Version),
	)
	selectedFixture, err := fixtures.SelectedName()
	if err != nil {
		return nil, err
	}
	stepUpMaxAge, err := configuredMFAStepUpMaxAge()
	if err != nil {
		return nil, err
	}
	adapters.SetRecentStepUpMaxAge(stepUpMaxAge)
	sessionPolicy, err := configuredSessionPolicy()
	if err != nil {
		return nil, err
	}

	if otlpEndpointConfigured() {
		metricProvider, oerr := enableOTELMetrics(ctx)
		if oerr != nil {
			w.Warn("OTEL metrics exporter could not be built; service continues without metrics export", wool.ErrField(oerr))
		} else {
			otelMetricProvider = metricProvider
		}
	}

	store, err := infra.NewPostgresStore(ctx)
	if err != nil {
		return nil, err
	}
	hostedApps := os.Getenv("CODEFLY_HOST_SOLUTION_APPS") == "1"
	if hostedApps && (!codefly.IsLocal() || infra.InCluster()) {
		return nil, fmt.Errorf("solution apps are restricted to native local runs")
	}
	if !hostedApps {
		if err := store.RequireOrdinaryInstallations(ctx); err != nil {
			return nil, err
		}
	}

	service, err := business.NewService(store)
	if err != nil {
		return nil, err
	}
	frontendSource, err := frontendpayload.Configure(ctx, codefly.For(ctx), codefly.IsLocal(), infra.InCluster())
	if err != nil {
		return nil, err
	}
	service.SetFrontendArtifactSource(frontendSource)
	if value := workspaceEnv("federation", "FRONTEND_LAZY_LOAD_WINDOW"); value != "" {
		window, err := time.ParseDuration(value)
		if err != nil || window <= 0 {
			return nil, fmt.Errorf("federation/FRONTEND_LAZY_LOAD_WINDOW must be a positive duration")
		}
		service.SetFrontendLazyLoadWindow(window)
	}
	effectReceipts, closeEffectReceipts, err := store.NewEffectReceipts()
	if err != nil {
		return nil, err
	}
	if err = service.ConfigureSourceOperationReceipts(effectReceipts); err != nil {
		closeEffectReceipts()
		return nil, err
	}
	// The pool is owned by the process; close the receipt handle at shutdown.
	go func() { <-ctx.Done(); closeEffectReceipts() }()
	abuseVerifier, err := configuredAbuseVerifier()
	if err != nil {
		return nil, err
	}
	service.SetAbuseVerifier(abuseVerifier)
	_, abuseDisabled := abuseVerifier.(abuse.DisabledVerifier)
	if abuseDisabled {
		w.Warn("ABUSE PROTECTION DISABLED — anonymous endpoints (Authenticate, RegisterUser, JoinWaitlist) are guarded by rate limiting alone; set ABUSE_PROTECTION_MODE=turnstile before serving production traffic")
	}

	// Per-IP rate limiting attributes anonymous traffic to a source address.
	// TRUSTED_PROXY_CIDRS lists the proxies whose X-Forwarded-For we honor;
	// an invalid entry fails boot rather than silently trusting a spoofable
	// header.
	trustedProxies, err := adapters.ParseTrustedProxyCIDRs(workspaceEnv("security", "TRUSTED_PROXY_CIDRS"))
	if err != nil {
		return nil, err
	}
	adapters.WithTrustedProxies(trustedProxies)
	if len(trustedProxies) == 0 {
		w.Warn("TRUSTED_PROXY_CIDRS unset — behind an ingress, per-IP rate limiting attributes all X-Forwarded-For traffic to the proxy's own IP (one shared bucket); set it to the ingress CIDRs to bucket by real client IP")
	}
	if err := service.SetAcquisitionMode(os.Getenv("ACQUISITION_MODE")); err != nil {
		return nil, err
	}
	if configured := strings.TrimSpace(os.Getenv("WAITLIST_EMAIL_VERIFICATION")); configured != "" {
		required, parseErr := strconv.ParseBool(configured)
		if parseErr != nil {
			return nil, fmt.Errorf("configure waitlist email verification: %w", parseErr)
		}
		service.SetWaitlistEmailVerification(required)
	}
	// Cross-tenant job administration is isolated from request traffic at the
	// connection-pool boundary. The API exposes payload-free metadata only;
	// replay copies payload bytes inside PostgreSQL under app_job_worker.
	jobWorkerPool, err := infra.NewJobWorkerPool(ctx)
	if err != nil {
		return nil, fmt.Errorf("configure job operations database pool: %w", err)
	}
	jobStore := infra.NewPostgresJobStore(jobWorkerPool)
	// Durable job-operations metrics are enabled only when OTEL metrics are, i.e.
	// otelMetricProvider != nil (the cell has a collector). Without one the global
	// meter is a no-op, so building the monitor would poll the job store every
	// interval to feed instruments nothing can read; keep it nil and let the
	// Start/Shutdown nil-checks below skip it entirely.
	jobOperationsMonitor, err := newDurableJobMetricsMonitor(otelMetricProvider != nil, jobStore)
	if err != nil {
		return nil, fmt.Errorf("configure durable job metrics: %w", err)
	}
	service.SetJobOperations(jobStore)
	// Domain-event administration (#494 P3) reads the same isolated worker pool:
	// per-type counters and relay lag from domain_events, dead-letters from the
	// inbox, and live subscriptions across every principal — payload-free, and on
	// app_job_worker so request traffic never gains that cross-tenant reach.
	service.SetEventOperations(infra.NewPostgresEventOperations(jobWorkerPool))
	service.SetWebhookJobProducer(store)

	// Module-facing capability surface (issue #463): a request-scoped
	// transactional producer for tenant/subject enqueue and the privileged
	// worker store for claim/lease/finalize and global inbox enqueue.
	//
	// NO REGISTRY IS READ HERE. The module principal registry is derived, each
	// reconcile pass, from the delivered authority documents inside the module
	// envelope a platform super_admin writes, and swapped in live — so the host
	// starts with an empty registry, which denies every module caller until the
	// first pass installs what delivery and the envelope agree on. Nothing in
	// this process's environment can name a module principal.
	service.SetModuleCapabilities(store, jobStore, nil)
	// codefly:gateway-route-exempt Internal install consumer protocol; only the gateway calls accounts directly with the internal credential.
	adapters.RegisterHTTPRoute(adapters.InstallationStepPath, adapters.NewInstallationStepHandler(service))
	if hostedApps {
		service.EnableSolutionApps()
	}
	// Even with activation off the gateway must check current protection.
	adapters.RegisterSolutionApps(service)
	// The envelope's persistence, wired whether or not this host receives
	// deliveries: a platform super_admin can write the ceiling before the first
	// document arrives.
	service.SetModuleEnvelopeStore(store)
	// The hop's admission keys: registered by whichever replica the hop
	// reaches, published by every replica from the same rows.
	service.SetAdmissionKeyStore(store)
	// Explicit organization delegation is separate from module identity. A
	// projected policy is refreshed by the delivery system and read per call.
	installerHandler, err := configuredModuleInstaller(service)
	if err != nil {
		return nil, fmt.Errorf("configure module installer policy: %w", err)
	}
	if installerHandler != nil {
		// codefly:gateway-route-exempt the module-facing capability surface; a caller presents a module Work Context and reaches it over the mesh, never the public edge
		adapters.RegisterHTTPRoute("/v1/module-installations/", installerHandler)
	}

	// Domain-event pub/sub (issue #493): the reference events.Transport over the
	// durable jobs platform. A module publish joins its WithOrgTx transaction so
	// the insert is the transactional outbox and the tenant gate re-checks under
	// app_tenant; the relay worker then drains domain_events after commit, fanning
	// each event out to matching subscriptions on the app_job_worker pool
	// (BYPASSRLS, so it resolves events and subscriptions across every tenant).
	// The relay is also the outbound-webhook fan-out: a webhook endpoint is an
	// event_subscriptions row with delivery = webhook (#488), and this is the
	// dispatcher it is delivered through.
	eventTransport := infra.NewPostgresEventTransport(
		jobStore, jobWorkerPool, "events-relay-"+uuid.NewString(), time.Minute,
		infra.WithWebhookRelay(infra.NewPostgresWebhookRelay(store)),
	)
	service.SetModuleEventTransport(eventTransport)
	eventRelayWorker := infra.NewEventRelayWorker(eventTransport, 0)

	// The follow bridge (FOLLOWS.md) is host-internal, which is what keeps it
	// inside the boundary: the composed catalog declares which resources are
	// followable, the host subscribes itself over exactly those types on its own
	// reserved queue, and the worker resolves access through the store directly
	// rather than through a module-facing RPC. Declaring nothing leaves every
	// piece of this inert.
	declared := eventcatalog.Followable()
	followables := make([]business.FollowableResource, 0, len(declared))
	for _, followable := range declared {
		followables = append(followables, business.FollowableResource{
			ResourceType: followable.ResourceType,
			Events:       followable.Events,
		})
	}
	service.SetFollowables(followables)
	// Materialization is idempotent, so a restart converges on the rows that
	// already exist. It deliberately does not fail startup: VerifyEventWiring
	// short-circuits on a wired transport and never reaches the database, so this
	// is the only write at boot, and returning its error would turn a momentary
	// database outage into a crash-loop for the whole service. Leaving the host
	// unsubscribed would silently drop every followable event, so the failure is
	// loud and retried in the background rather than tolerated.
	if err := service.MaterializeFollowSubscriptions(ctx); err != nil {
		wool.Get(ctx).In("follows").Error(
			"cannot materialize follow subscriptions; retrying in the background",
			wool.ErrField(err))
		go retryFollowSubscriptions(ctx, service)
	}
	followFanoutWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.FollowFanoutQueue,
		Handler:    service.FollowFanoutHandler(),
		RetryDelay: business.FollowFanoutRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// Fail fast if a deployment ever ends up with live subscriptions but no
	// transport: without one, every publish is a silent no-op and subscribers
	// receive nothing. The transport is wired unconditionally just above, so this
	// is a regression guard — but it converts a future mis-wiring from invisible
	// event loss into a startup error.
	if err := service.VerifyEventWiring(ctx); err != nil {
		return nil, err
	}
	// The symmetric guard for the other half of fan-out: a transport with no
	// outbound dispatcher relays to module queues and silently never to webhook
	// endpoints, which is the same invisible loss one layer over.
	if err := eventTransport.RequireWebhookRelay(); err != nil {
		return nil, err
	}

	eventRegistry, err := analytics.DefaultRegistry()
	if err != nil {
		return nil, err
	}
	analyticsSink, analyticsEnabled, err := configuredAnalyticsSink()
	if err != nil {
		return nil, err
	}
	var analyticsWorker *jobs.Worker
	if analyticsEnabled {
		productEventOutbox, err := analytics.NewOutbox(store, eventRegistry)
		if err != nil {
			return nil, err
		}
		service.SetProductAnalytics(eventRegistry, productEventOutbox)
		analyticsHandler, err := analytics.NewExportHandler(analytics.ExportHandlerConfig{
			Destination: analyticsSink,
			Deliveries:  jobStore,
		})
		if err != nil {
			return nil, err
		}
		analyticsWorker, err = jobs.NewWorker(jobs.WorkerConfig{
			Store:      jobStore,
			Queue:      analytics.ExportQueue,
			Handler:    analyticsHandler,
			RetryDelay: analytics.ExportRetryDelay,
		})
		if err != nil {
			return nil, err
		}
	}

	// The key service is a required security dependency: the API-key keyed hash
	// and every sealed credential must be stable across replicas and fail
	// closed. Which service holds the keys — Vault in-cluster, the cell's cloud
	// key service on a hosted deployment — is selected in the `key-service`
	// configuration group and refused here when it cannot work.
	keys, err := keyservice.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("configure key service: %w", err)
	}
	cipher := keys.Cipher
	service.SetHasher(cipher)
	// The Work Context key ring: a key version a rotation creates is sealed
	// by the key service, and the rotation runs on a timer as the
	// `key-service` group states it (work_context_keys.go).
	workContextKeys, err := configuredWorkContextKeyRotation()
	if err != nil {
		return nil, err
	}
	service.SetWorkContextKeyCustody(business.WorkContextKeyCustody{
		Cipher: cipher, Prepublication: workContextKeys.prepublication, Retention: workContextKeys.retention,
	})
	service.SetMFASecretCipher(cipher)
	service.SetOrgIdentityProviderCipher(cipher)
	service.SetConnectorCipher(cipher)
	service.SetGitHubConnector(githubconnector.NewConnector(
		githubconnector.WithBaseURL(os.Getenv("GITHUB_API_BASE_URL"))))
	// Datasource connector (issue #274): per-source credentials are sealed by the
	// key service, and pulled files are enqueued onto the durable inbox seam the
	// documents module consumes. GITHUB_API_BASE_URL overrides api.github.com for
	// GitHub Enterprise or tests.
	service.SetDatasourceConnector(cipher, jobStore, os.Getenv("GITHUB_API_BASE_URL"))
	// Object-storage sources are read through the composed object-storage
	// service, under a per-call binding of each source's bucket and credential.
	objectStorage, err := dialObjectStorage(ctx)
	if err != nil {
		return nil, err
	}
	if objectStorage != nil {
		if err := service.SetObjectStorage(ctx, storagev1.NewObjectStorageClient(objectStorage)); err != nil {
			// Not a start failure: the host runs, and object storage is refused
			// by name in the catalog, at AddSource and at sync.
			wool.Get(ctx).Warn("the composed object-storage service cannot read a tenant's bucket; object-storage datasources are unavailable", wool.ErrField(err))
		}
	}
	// The daily audit archive writes to the same composed object-storage
	// service, but unbound: its Put carries no bucket, so it lands in that
	// service's own configured bucket — the host's, not a tenant's. The prefix
	// is accounts' to name and the bucket is the composition's, which is why
	// AUDIT_ARCHIVE_URI is refused if it names one.
	auditArchivePrefix, err := business.ParseAuditArchiveURI(workspaceEnv("audit-archive", "AUDIT_ARCHIVE_URI"))
	if err != nil {
		return nil, err
	}
	switch {
	case auditArchivePrefix == "":
		// Say it at boot. "Is the audit log archived off this database?" was
		// otherwise answerable only by reading configuration on the box, and the
		// answer that matters — no — looked exactly like a host that had one.
		w.Info("no audit archive is configured (audit-archive/AUDIT_ARCHIVE_URI); the audit log's only copy is this database")
	case objectStorage == nil:
		// A configured destination with nothing to write it through is a
		// misconfiguration, not a degraded mode: the operator asked for an
		// archive and would otherwise get silence.
		return nil, fmt.Errorf(
			"audit-archive/AUDIT_ARCHIVE_URI is set to %q but no object-storage service is composed, so no day could ever be archived; compose one or clear the key",
			auditArchivePrefix)
	default:
		service.SetAuditArchive(business.AuditArchive{
			Prefix: auditArchivePrefix,
			Store:  objectstore.NewHostStore(storagev1.NewObjectStorageClient(objectStorage)),
		})
		w.Info("daily audit archive enabled", wool.Field("prefix", auditArchivePrefix))
	}
	// Every provider credential's operations are metered in one window shared by
	// every replica, so a sync a person starts is served before background work.
	service.SetDatasourceBudgetStore(store)
	// The App registration is deployment custody: the signing key is read here
	// and never copied onto a source record. Unset leaves sources on their own
	// stored fine-grained PAT.
	service.SetGitHubAppRegistration(
		workspaceEnv("github-app", "GITHUB_APP_ID"),
		workspaceEnv("github-app", "GITHUB_APP_PRIVATE_KEY"),
		workspaceEnv("github-app", "GITHUB_APP_SLUG"),
		workspaceEnv("github-app", "GITHUB_APP_WEBHOOK_SECRET"),
	)
	branchKey := workspaceEnv("github-app", "GITHUB_BRANCH_PRIVATE_KEY")
	if !isProvisionedCredential(branchKey) {
		branchKey = ""
	}
	branches, err := service.GitHubBranchBinding(workspaceEnv("github-app", "GITHUB_BRANCH_BINDING"), branchKey)
	if err != nil {
		return nil, err
	}
	if branches != nil {
		if raw := os.Getenv("GITHUB_API_BASE_URL"); raw != "" {
			u, parseErr := url.Parse(raw)
			if parseErr != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, fmt.Errorf("GitHub publication requires an HTTPS API origin")
			}
		}
		handler := adapters.NewBranchHandler(service, branches)
		adapters.RegisterHTTPRoute(adapters.BranchRequestPath, handler)
		adapters.RegisterHTTPRoute(adapters.BranchPublishPath, handler)
	}
	// The OAuth client is what attributes an installation to the person who
	// installed it. Without it the host could only prove an installation exists,
	// which is true of every tenant's installation, so onboarding stays off.
	service.SetGitHubAppOAuth(
		workspaceEnv("github-app", "GITHUB_APP_CLIENT_ID"),
		workspaceEnv("github-app", "GITHUB_APP_CLIENT_SECRET"),
	)
	if err := service.ConfigureDatasourceOAuth(workspaceEnv("datasource-oauth", "providers"), workspaceEnv("datasource-oauth", "client_id"), workspaceEnv("datasource-oauth", "client_secret")); err != nil {
		return nil, err
	}

	webhookPolicy := business.NewWebhookEndpointPolicy()
	service.SetWebhookSecurity(cipher, webhookPolicy)
	webAuthnRPID, webAuthnDisplayName, webAuthnOrigins, err := configuredWebAuthn()
	if err != nil {
		return nil, fmt.Errorf("configure WebAuthn: %w", err)
	}
	webAuthnEngine, err := infra.NewWebAuthnEngine(webAuthnRPID, webAuthnDisplayName, webAuthnOrigins)
	if err != nil {
		return nil, err
	}
	service.SetWebAuthnEngine(webAuthnEngine)
	if migrated, err := store.MigrateLegacyMFASecrets(ctx, cipher); err != nil {
		return nil, fmt.Errorf("migrate legacy MFA secrets: %w", err)
	} else if migrated > 0 {
		w.Info("encrypted legacy MFA secrets", wool.Field("count", migrated))
	}
	if migrated, disabled, err := store.MigrateLegacyWebhookSecrets(ctx, cipher); err != nil {
		return nil, fmt.Errorf("migrate legacy webhook secrets: %w", err)
	} else if migrated > 0 {
		w.Info("encrypted legacy webhook secrets",
			wool.Field("count", migrated),
			wool.Field("disabled_empty_secret_endpoints", disabled))
	}
	// A key-service cutover: re-seal every enveloped column under the selected
	// backend, and report what still references the one being migrated away
	// from. This runs only while a previous backend is configured, which is
	// exactly the cutover window — a settled deployment does no work here.
	//
	// Reads already work from the moment both backends are bound, because every
	// envelope names the backend that sealed it. This exists for the other half:
	// withdrawing the outgoing backend is safe only once nothing references it,
	// and the remaining count is what an operator reads to know that. The sweep
	// is restart-safe and idempotent, so an interrupted run resumes and two
	// replicas cannot fight over a row.
	if previous := cipher.PreviousTag(); previous != "" {
		outcomes, err := store.ResealEnvelopes(ctx, cipher)
		resealed, remaining, detail := infra.ResealReport(outcomes)
		if err != nil {
			return nil, fmt.Errorf("re-seal stored credentials under the selected key service: %w", err)
		}
		w.Info("re-sealed stored credentials under the selected key service",
			wool.Field("resealed", resealed),
			wool.Field("previous_backend", previous),
			wool.Field("still_referencing_another_backend", len(remaining) > 0))
		if len(remaining) > 0 {
			// Named, not merely counted: an operator who withdraws the previous
			// backend now makes these unreadable, and "which rows" is the
			// difference between a retry and an incident.
			w.Warn("stored credentials still reference a key service other than the selected one — do not withdraw it yet",
				wool.Field("columns", strings.Join(detail, "; ")))
		}
	}

	// Auth pipeline: IdentityResolver + JWTMinter + optional provider
	// validator/exchanger chain for the OAuth code flow.
	// SessionStore needs WithUserTx/WithControlPlane helpers (sessions is
	// RLS-protected per Phase 2H); pass *PostgresStore which
	// implements them.
	sessionStore := pgauth.NewSessionStore(store, sessionPolicy)
	resolver := pgauth.NewResolver(store)
	resolver.SetBootstrapAdminEmail(applicationEnv("BOOTSTRAP_ADMIN_EMAIL"))
	signupMode, err := auth.ParseSignupMode(identityEnv("IDENTITY_SIGNUP_MODE"))
	if err != nil {
		return nil, err
	}
	resolver.SetSignupMode(signupMode)
	authProvider := configuredAuthProvider(selectedFixture)
	if err := requireLocalForDevFixtureProvider(authProvider, codefly.IsLocal()); err != nil {
		return nil, err
	}
	priv, err := loadSigningKey(ctx, keys, devFixtureAuthProvider(authProvider), codefly.IsLocal())
	if err != nil {
		return nil, err
	}
	// Default fail-closed: a token whose revocation status can't be read is
	// denied. Accounts verifies the bearer of every request itself, behind the
	// auth-gateway as much as without it, so this decides what a
	// revocation-store outage does to all of them. An operator can opt into
	// fail-open to keep serving through one, trading a revoked token's
	// remaining-TTL exposure for availability — the same choice the
	// auth-gateway ext_authz check exposes via SIDECAR_REVOCATION_FAIL_OPEN.
	// The two are separate keys: a deployment that sets only the gateway's
	// still refuses here during an outage.
	revocationFailOpen := strings.EqualFold(strings.TrimSpace(workspaceEnv("security", "ACCOUNTS_REVOCATION_FAIL_OPEN")), "true")
	if revocationFailOpen {
		wool.Get(ctx).Warn("ACCOUNTS_REVOCATION_FAIL_OPEN enabled: a revocation-store outage will admit possibly-revoked access tokens until they expire")
	}
	// One issuer, resolved once, for the published RFC 8414 metadata AND for the
	// `iss` of every token minted — the only way the two can be proved equal. A
	// deployment with no configured base URL keeps the pre-metadata literal and
	// publishes no metadata, so the two cannot disagree there either.
	tokenIssuer, err := configuredTokenIssuer()
	if err != nil {
		return nil, err
	}
	var migratingIssuers []string
	if tokenIssuer != business.LegacyTokenIssuer {
		// Accepted, not minted: every unexpired token and every session about to
		// rotate into one still carries the literal, so refusing it at the moment
		// the URL starts being minted would sign out every live session.
		migratingIssuers = []string{business.LegacyTokenIssuer}
		wool.Get(ctx).Info("access tokens now name the host's own URL as issuer; the previous literal stays accepted until outstanding tokens expire",
			wool.Field("issuer", tokenIssuer))
	}
	minter := ed25519minter.New(ed25519minter.Config{
		Issuer:                     tokenIssuer,
		Audience:                   "saas-starter",
		AdditionalAcceptedIssuers:  migratingIssuers,
		SessionPolicy:              sessionPolicy,
		AdditionalVerificationKeys: previousSigningKeys(ctx),
		RevocationFailOpen:         revocationFailOpen,
	}, priv, sessionStore)
	service.SetOAuthIssuer(oauthIssuerOf(tokenIssuer))

	service.SetIdentityResolver(resolver)
	service.SetJWTMinter(minter)
	// The standards-named HTTP endpoint must return a top-level JSON Web Key
	// Set. grpc-gateway otherwise wraps the document in JWKSResponse.keys_json,
	// which generic verifiers correctly reject.
	adapters.RegisterHTTPRoute(
		"/v1/auth/.well-known/jwks.json",
		adapters.NewJWKSHTTPHandler(service),
	)
	// NO MODULE OR SOLUTION SECRET IS READ HERE (#1056). A module proves which
	// module it is with its pod's projected ServiceAccount token, which
	// BindExecution reviews and holds against the workloads its applied module
	// manifest lists; MODULE_IDENTITY_SECRETS, MODULE_REGISTRATION_SECRETS and
	// SOLUTION_REGISTRATION_SECRETS are deleted with both registration mints.
	// Execution binding is wired with delivery below, because the workloads
	// come from delivered manifests: a host with no delivery mints for no
	// module.

	// Declared module and solution presence (issue #952). Delivery POSTs one
	// signed module manifest carrier per instance to the delivery endpoint;
	// this host verifies, authorises and admits it on receipt and persists it,
	// and the reconciler reads its desired set from that durable inbox on every
	// pass, asks Core whether each manifest may be applied, and reconciles what
	// it admits into the durable declaration registry.
	//
	// Unset SOLUTION_HOST_COORDINATE leaves the whole surface off — no
	// reconciler and no delivery endpoint — and nothing on this host is
	// declared. A coordinate lets this host refuse a document delivered to the wrong
	// place, and core's check is the only thing standing between this host and
	// another host's desired state.
	solutionHostBindingReconciler, err := configuredSolutionHostBindingReconciler(service, store)
	if err != nil {
		return nil, fmt.Errorf("configure solution host binding reconciler: %w", err)
	}

	// What this host states of enforcement profiles and declared freshness,
	// read before the authority core is built from it (NewGrpServer).
	authorityEnforcement, err := configuredAuthorityEnforcement()
	if err != nil {
		return nil, fmt.Errorf("configure authority enforcement: %w", err)
	}
	service.SetAuthorityEnforcement(authorityEnforcement)

	// A narrowing of authority (removing a member, revoking a grant,
	// uninstalling, closing a withdrawn target) applies directly, recorded in
	// the audit journal in the same transaction (business/narrowing.go).

	// Enforcement at use. Every module capability path re-reads the live
	// installation, producer epoch and binding revision through these, and
	// AuthorizeModuleCapability refuses outright when they are absent — a host
	// that cannot re-read cannot honour a narrowing, so it must not fall back to
	// the declared ceiling alone.
	service.SetModuleAuthorityReads(store, nil)
	// The row-backed half of every Work Context's seal: a person's held
	// installation, epoch and revision. Minting and verifying both read it, so
	// a host without it mints and verifies nothing.
	service.SetWorkContextSealStore(store)

	// Permissions plugin: configure signing keys before NewServer builds the
	// generated gRPC registrations. The ed25519 key is
	// the SAME one we use for JWT minting (Platform Host's cluster
	// identity); plugins running in this cluster verify both with
	// the matching public key. The HMAC fallback is read through the Codefly
	// SDK; the host populates it when spawning plugins. In
	// dev (no host, no env), v2 (ed25519) takes precedence so the
	// approve flow still works end-to-end.
	permissionsplugin.Default().
		WithEd25519Key([]byte(priv)).
		WithHMACSecret([]byte(codefly.ScopedAuthSecret())).
		WithWorkContextAuthority("saas-starter", minter.KeyID())

	// Server-side OAuth state signer. Seeded from the JWT private key so
	// state survives across api restarts and is consistent across
	// instances. Without this, OAuth callbacks rely solely on the FE's
	// sessionStorage check — fine for single-page-app threat models but
	// not defense-in-depth.
	stateSigner, err := auth.NewOAuthStateSigner(priv)
	if err != nil {
		return nil, fmt.Errorf("configure oauth state signer: %w", err)
	}
	service.SetOAuthStateSigner(stateSigner)

	// Registered first-party clients (issue #853). Wired regardless of the
	// configured identity provider: a client signs in on the host's login page
	// whatever authenticates the person behind it, so the registry is not part
	// of any one provider's stack. An unset declaration registers no client,
	// which refuses the flow rather than disabling a check.
	clientRegistry, err := auth.NewClientRegistry(identityEnv("IDENTITY_REGISTERED_CLIENTS"))
	if err != nil {
		return nil, fmt.Errorf("configure registered clients: %w", err)
	}
	service.SetClientRegistry(clientRegistry)

	// Client ID Metadata Document clients (issue #1003). A client whose
	// client_id is an https URL publishes its own registration there; the host
	// fetches and validates it, and writes nothing durable. Whether this host
	// trusts that mechanism is a DEPLOYMENT decision, not a per-tenant one —
	// see the handbook's decisions/registered-clients.md — and an unset
	// declaration refuses every such client, exactly as an unset registry
	// registers none.
	clientMetadataPolicy, err := auth.NewClientMetadataPolicy(
		identityEnv("IDENTITY_CLIENT_METADATA_DOCUMENTS"))
	if err != nil {
		return nil, fmt.Errorf("configure client metadata documents: %w", err)
	}
	service.SetClientMetadataResolver(auth.NewClientMetadataResolver(clientMetadataPolicy))

	// The OAuth 2.1 / MCP authorization-server surface. Raw HTTP rather than
	// transcoded RPCs because the token endpoint's form encoding and error
	// bodies are the contract a standards-written client reads; see
	// pkg/adapters/oauth_http.go.
	// Each path on its own, spelled out rather than looped: RegisterHTTPRoute
	// matches by prefix, so registering the `/v1/oauth2/` namespace would claim
	// every path under it and promise the gateway routes something below it —
	// and the correspondence gate in module/tools can only check a call site it
	// can resolve statically, which a loop over a slice is not.
	oauthHandler := adapters.NewOAuthHTTPHandler(service)
	adapters.RegisterHTTPRoute(adapters.OAuthMetadataPath, oauthHandler)
	adapters.RegisterHTTPRoute(adapters.OAuthAuthorizeValidatePath, oauthHandler)
	adapters.RegisterHTTPRoute(adapters.OAuthAuthorizeGrantPath, oauthHandler)
	adapters.RegisterHTTPRoute(adapters.OAuthTokenPath, oauthHandler)

	// Authentication mode is explicit in the Codefly identity configuration.
	// A selected fixture is an optional data seed and cannot replace the
	// configured provider. Fixture authentication must itself be selected and
	// additionally requires an explicit fixture.
	v, ex, err := buildProviderStack(authProvider, selectedFixture)
	if err != nil {
		return nil, fmt.Errorf("configure authentication: %w", err)
	}
	switch authProvider {
	case "dev":
		service.SetDevelopmentTokenValidator(v)
	case "header-jwt":
		// Gateway-pre-authenticated: no OAuth ceremony, no code exchange. The
		// login route consumes the configured identity header and hands its
		// value to the validator; sessions/refresh/MFA are unchanged afterwards.
		headerName := identityEnv("IDENTITY_HEADER_NAME")
		if !hasConfiguredValue(headerName) {
			return nil, fmt.Errorf("identity provider header-jwt requires IDENTITY_HEADER_NAME")
		}
		service.SetHeaderJWTTokenValidator(v)
		adapters.SetHeaderJWTLoginHeader(headerName)
	default:
		// user_identities.provider is a foreign key into the identity_providers
		// catalog. Verify the configured provider is registered now so an
		// unseeded name fails at startup with a precise error instead of a raw
		// FK violation at the user's first login.
		registered, err := store.ProviderRegistered(ctx, authProvider)
		if err != nil {
			return nil, fmt.Errorf("verify identity provider registration: %w", err)
		}
		if !registered {
			return nil, fmt.Errorf(
				"identity provider %q is not registered in identity_providers; add a database migration seeding it", authProvider)
		}
		if authProvider == "workos" {
			// SSO administration is a WorkOS-specific optional adapter. Other
			// identity providers cannot accidentally activate it by exposing a
			// similarly named management credential.
			service.SetSSOManagementAPIKey(identityProviderSecret("IDENTITY_MANAGEMENT_API_KEY"))
		}
		oauthPolicy, err := buildOAuthRequestPolicy(authProvider)
		if err != nil {
			return nil, fmt.Errorf("configure OAuth request policy: %w", err)
		}
		service.SetOAuthRequestPolicy(oauthPolicy)
		service.SetTokenValidator(v)
		service.SetCodeExchanger(ex)

		// Signing out of this host does not sign the person out of the identity
		// provider: the provider's session cookie is in their browser, and the
		// next sign-in through it is silent. RP-initiated logout and
		// back-channel logout are the two halves of closing that, and a provider
		// offers them independently, so each is wired on its own evidence.
		signOut := configuredProviderSignOut(ctx, authProvider)
		if verifier, ok := v.(business.LogoutTokenVerifier); ok {
			signOut.LogoutTokens = verifier
		}
		service.SetProviderSignOut(signOut)
		if service.ProviderSignOutConfigured() {
			adapters.RegisterHTTPRoute(adapters.BackchannelLogoutPath, adapters.NewBackchannelLogoutHandler(service))
			w.Info("provider back-channel logout enabled", wool.Field("path", adapters.BackchannelLogoutPath))
		} else {
			// An unauthenticated route whose only honest answer is a refusal is
			// worse than no route: it answers, so it looks implemented.
			w.Info("the configured identity provider cannot verify a back-channel logout token; no such endpoint is mounted")
		}
		if signOut.EndSessionEndpoint == "" {
			w.Info("the configured identity provider publishes no end_session_endpoint; a sign-out ends the host session only",
				wool.Field("provider", authProvider))
		}

		// Per-org identity provider registry (issue #107). Orgs with an active
		// row in org_identity_providers resolve to their own stack; every other
		// org falls back to this global default (v, ex). Stacks build lazily on
		// first use and are cache-invalidated when their configuration changes.
		service.SetIdentityProviderRegistry(
			newIdentityProviderRegistry(store, cipher, authProvider, v, ex))
	}

	// Audit persistence and matching webhook fan-out share one database
	// transaction. There is no process-local queue to saturate or lose on crash.
	// AUDIT_SINK=both additionally tees each org-scoped audit row to an external
	// warehouse, fed asynchronously from the durable outbox — Postgres stays the
	// atomic source of truth (an external destination cannot join its tx).
	auditSinkMode, externalAuditSink, err := configuredAuditSink()
	if err != nil {
		return nil, err
	}
	if err := validateAuditArchiveMode(auditSinkMode, auditArchivePrefix); err != nil {
		return nil, err
	}
	var auditEmitterOpts []business.DurableAuditEmitterOption
	var auditWarehouse *infra.WarehouseAuditWriter
	var closeAuditWarehouse func()
	var stopAuditPublisher func()
	if auditSinkMode == auditSinkWarehouse {
		var reader *infra.WarehouseAuditReader
		closeAuditWarehouse, auditWarehouse, reader, err = connectAuditWarehouse(ctx, store)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				closeAuditWarehouse()
			}
		}()
		service.SetAuditLogReader(reader)
		auditEmitterOpts = append(auditEmitterOpts, business.WithWarehouseAuditWriter(auditWarehouse))
	}
	if auditSinkMode == auditSinkBoth {
		auditEmitterOpts = append(auditEmitterOpts, business.WithExternalTee())
	}
	// Every org-scoped audit record publishes its external domain event in the
	// same transaction; that event is what the relay fans out to the endpoints
	// subscribed to its type.
	auditEmitterOpts = append(auditEmitterOpts, business.WithDomainEventTransport(eventTransport))
	auditEmitter, err := business.NewDurableAuditEmitter(store, store, auditEmitterOpts...)
	if err != nil {
		return nil, err
	}
	service.SetAuditEmitter(auditEmitter)
	// Refuse to serve behind an emitter that cannot write on the caller's
	// transaction: every security mutation commits its audit row and webhook
	// fan-out inside its own transaction, and an emitter without EmitTx would let
	// those mutations succeed unrecorded.
	if err := service.VerifyAuditWiring(); err != nil {
		return nil, err
	}

	var auditExportWorker *jobs.Worker
	if auditSinkMode == auditSinkBoth {
		// The tee carries org-scoped events only. Control-plane / platform-admin
		// audit events (NULL org) are Postgres-only: the job platform reserves
		// global-scope enqueue for the privileged worker pool, which opens its own
		// transaction and so cannot commit atomically with the audit row. Surface
		// this so operators don't assume the warehouse holds platform events.
		w.Warn("AUDIT_SINK=both tees only org-scoped audit events to the external sink; control-plane/platform-admin (NULL-org) events remain Postgres-only")
		auditExportHandler, err := business.NewAuditExportJobHandler(externalAuditSink, store)
		if err != nil {
			return nil, err
		}
		auditExportWorker, err = jobs.NewWorker(jobs.WorkerConfig{
			Store:      jobStore,
			Queue:      business.AuditExportQueue,
			Handler:    auditExportHandler,
			RetryDelay: business.AuditExportRetryDelay,
		})
		if err != nil {
			return nil, err
		}
	}

	// Reconcile the audit event-type registry projection from the code catalog
	// and provision the current + upcoming monthly partitions so audit writes
	// always have a target. Best-effort: a transient failure here must not
	// block boot; the retention tick re-provisions partitions on its cycle.
	// A catalog that collides with a solution-declared type is not transient —
	// this release cannot own that name without reinterpreting rows already
	// written under the solution's schema — so it fails boot.
	if err := store.WithControlPlane(ctx, func(ctx context.Context) error {
		return store.SyncAuditEventTypes(ctx, business.AuditEventCatalog())
	}); err != nil {
		if errors.Is(err, business.ErrAuditCatalogCollision) {
			return nil, fmt.Errorf("audit event-type registry sync: %w", err)
		}
		wool.Get(ctx).Warn("audit event-type registry sync failed", wool.ErrField(err))
	}
	if err := store.WithControlPlane(ctx, func(ctx context.Context) error {
		return store.EnsureAuditPartitions(ctx, 3)
	}); err != nil {
		wool.Get(ctx).Warn("audit partition provisioning failed", wool.ErrField(err))
	}

	// Every outbound path shares the generated generic job runtime. This
	// separate pool can only read endpoint configuration and project outcomes.
	webhookSender := business.NewWebhookSender(cipher, webhookPolicy)
	webhookProjectionPool, err := infra.NewWebhookProjectionPool(ctx)
	if err != nil {
		return nil, fmt.Errorf("configure outbound webhook projection database pool: %w", err)
	}
	webhookJobHandler, err := business.NewOutboundWebhookJobHandler(
		infra.NewPostgresWebhookProjection(webhookProjectionPool), webhookSender,
	)
	if err != nil {
		webhookProjectionPool.Close()
		return nil, err
	}
	webhookWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store: jobStore, Queue: business.OutboundWebhookQueue,
		Handler: webhookJobHandler, RetryDelay: business.OutboundWebhookRetryDelay,
	})
	if err != nil {
		webhookProjectionPool.Close()
		return nil, err
	}

	// A deployment sells plans exactly when it takes payment for them. One that
	// does not enforces no plan limit: the default plan's seats, keys and meters
	// describe nothing anyone bought. The value is validated below, where the
	// billing provider is wired.
	billingProvider := strings.ToLower(strings.TrimSpace(os.Getenv("BILLING_PROVIDER")))
	planPolicy := business.PlanPolicyForBillingProvider(billingProvider)
	if planPolicy == business.NoPlansSold {
		w.Info("plan limits are not enforced: this deployment sells no plans (BILLING_PROVIDER is not stripe)")
	}
	service.SetEntitlementChecker(business.NewDefaultEntitlementChecker(store, planPolicy))

	// Redis wiring. accounts declares the `cache` dependency, and one client on
	// it carries two different things:
	//
	//   - org membership, a CACHE of the store: a codefly.dev/cache stack
	//     (in-process tier, the shared Redis layer, the store as origin) that
	//     every membership mutation invalidates across replicas;
	//   - revocation markers, OAuth nonces and rate-limit counters, which are
	//     authoritative STATE with no origin behind them (pkg/redisstate) and
	//     fail closed on a Redis error. That server must run noeviction.
	//
	// A connection that is missing, unreadable or malformed fails boot: it is a
	// configuration error, and running on would drop revocation silently. A
	// server that cannot be REACHED is not: the membership stack retries for a
	// bounded time, then runs store-only (every membership read goes to the
	// store, which is never stale), loudly, while revocation and nonces keep
	// failing closed per request until Redis answers.
	var closeCache func() error
	rateLimiterWired := false
	redisClient, err := infra.NewRedisClient(ctx)
	if err != nil {
		return nil, err
	}
	membershipCache, err := membership.Connect(ctx, infra.MembershipCacheLayer(redisClient), store, membership.BootRetry,
		membership.WithEviction(infra.LegacyMembershipKeyEvictor(redisClient)))
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("org membership cache: %w", err)
	}
	if cause := membershipCache.StoreOnly(); cause != nil {
		w.Error("ORG MEMBERSHIP CACHE IS STORE-ONLY — Redis could not be reached at boot, so every membership check reads the store until this replica restarts", wool.ErrField(cause))
	}
	registerMembershipCacheHealth(membershipCache)
	adapters.WithOrgMembershipCache(membershipCache)
	service.SetMembershipInvalidator(adapters.NewCacheInvalidator())
	state := redisstate.NewRedis(redisClient)
	// Wire Redis-backed access-token revocation. Without this,
	// Logout only kills the refresh chain — old access tokens
	// remain valid until natural expiry (15 min default).
	minter.SetRevoker(redisstate.NewTokenRevoker(state))
	// Redis-backed OAuth-state one-shot list so a captured state can't be
	// replayed within its TTL across replicas (the in-memory default only
	// covers a single process).
	stateSigner.SetNonceConsumer(redisstate.NewOAuthNonceConsumer(state))
	// Per-identity rate limiting. A hit Redis cannot count is refused
	// (fail-closed), like the revocation list above.
	adapters.WithRateLimiter(redisstate.NewRateLimiter(state))
	rateLimiterWired = true
	closeCache = func() error {
		membershipCache.Close()
		return redisClient.Close()
	}
	if anonymousEndpointsUnprotected(abuseDisabled, rateLimiterWired) {
		w.Warn("ANONYMOUS ENDPOINTS UNPROTECTED — abuse protection is disabled AND no Redis rate limiter is wired, so Authenticate/RegisterUser/JoinWaitlist have NO app-layer throttle; enable ABUSE_PROTECTION_MODE=turnstile or wire the cache dependency before serving production traffic")
	}

	adapters.WithService(service)

	// Local development surfaces the underlying Authenticate failure reason for
	// debugging; every deployed environment returns generic auth errors so the
	// identity/enumeration oracle stays closed (#208).
	adapters.SetExposeAuthErrorDetail(codefly.IsLocal())
	// A browser discards a Secure cookie on a plaintext loopback origin, so local
	// development needs the exemption; nothing else does, and the default keeps
	// Secure.
	adapters.SetAllowInsecureRefreshCookie(codefly.IsLocal())

	// Separate shared-secret guards for internal RPC admission and forwarded
	// gateway identity. Empty values fail closed; production deploys provide
	// independent high-entropy values to both accounts and auth-gateway.
	adapters.SetInternalToken(workspaceEnv("internal-auth", "CODEFLY_INTERNAL_TOKEN"))
	// A previous internal token stays valid alongside the current one during an
	// overlapping rotation window, so callers can be migrated without a flag day.
	adapters.SetInternalTokenRotation(workspaceEnv("internal-auth", "CODEFLY_INTERNAL_TOKEN_PREVIOUS"))
	// The gateway credential lives in its own group, which only accounts and
	// auth-gateway declare: internal-auth also reaches the frontend, and the
	// holder of this credential can assert any identity to accounts. The
	// previous value is accepted beside it only while a rotation rolls the
	// gateway, and only until its expiry (TRUST_BOUNDARY.md).
	gatewayCredentials, err := configuredGatewayTrust(time.Now())
	if err != nil {
		return nil, err
	}
	adapters.SetGatewayToken(gatewayCredentials.current)
	adapters.SetPreviousGatewayToken(gatewayCredentials.previous)
	adapters.SetPreviousGatewayTokenExpiresAt(gatewayCredentials.previousExpiresAt)
	// One delivered key per purpose, never derived from the perimeter credential:
	// see business.SetDatasourceKeys. A key a deployed runtime may not use is
	// passed as ABSENT, which leaves its purpose unavailable — the same answer as
	// an unprovisioned key, and the reason the loader does not need a second one.
	service.SetDatasourceKeys(
		usableDatasourceKey("DATASOURCE_CONTENT_TICKET_KEY", codefly.IsLocal()),
		usableDatasourceKey("DATASOURCE_ACCOUNT_LINK_KEY", codefly.IsLocal()),
	)

	centralEnforcement, err := configuredCentralEnforcement()
	if err != nil {
		return nil, err
	}
	if !centralEnforcement.Enforcing() {
		// Say the opt-out by name, at boot, every boot. A deployment running the
		// classify-only floor looks identical to one enforcing it until a call
		// that should have been denied is served, so the only place this can be
		// read is the boot log of the process that chose it.
		w.Warn("RBAC_CENTRAL_ENFORCEMENT=shadow: request-time central RBAC admission classifies only and denies nothing; unset this key to enforce")
	}
	adapters.SetCentralEnforcementMode(centralEnforcement.Enforcing())

	// /v1/status — public health probe surface. Probes run in parallel
	// with a 2s budget each; overall status is the worst result. The
	// FE /status page reads this; k8s liveness/readiness can too.
	adapters.RegisterStatusProbe(adapters.StatusProbe{
		Name: "postgres",
		Check: func(ctx context.Context) error {
			return store.Ping(ctx)
		},
	})
	// A deployment on the cloud key service has no Vault at all, so there is no
	// probe to register: registering one that always failed would report a
	// dependency this deployment deliberately does not have.
	if keys.VaultHealth != nil {
		adapters.RegisterStatusProbe(adapters.StatusProbe{
			Name:  "vault",
			Check: keys.VaultHealth,
		})
	}
	adapters.RegisterHTTPRoute("/v1/status", adapters.NewStatusHTTPHandler(service))
	// The live companion to the follow bridge above: the same declared followable
	// resources read forward by a connected client. It declares nothing of its
	// own, so a composition that declares no followable resource leaves the stream
	// open and silent rather than leaking undeclared journal traffic.
	adapters.RegisterHTTPRoute(adapters.SubscriptionStreamPath, adapters.NewSubscriptionStreamHandler(service))

	// Email production and transport are split by the generic outbox. Request
	// paths render templates and enqueue exact messages in their product
	// transaction; this worker is the only owner of the provider adapter. With
	// EMAIL_PROVIDER=disabled there is no outbox and no worker: every request path
	// already treats a nil outbox as "this deployment sends no email", and
	// invitations are then handed to the inviting administrator as a link.
	orgCreationPolicy, err := business.ParseOrganizationCreationPolicy(applicationEnv("ORGANIZATION_CREATION"))
	if err != nil {
		return nil, fmt.Errorf("application: %w", err)
	}
	service.SetOrganizationCreationPolicy(orgCreationPolicy)

	emailConfig, err := configuredEmail(ctx, codefly.IsLocal())
	if err != nil {
		return nil, err
	}
	appBase, err := configuredApplicationBaseURL()
	if err != nil {
		return nil, err
	}
	// The one origin this deployment treats as its own: what binds an OAuth
	// redirect, an authenticator's relying party and every emailed link. From here
	// on a forwarded origin is honoured only when it equals this one, so no hop can
	// substitute a caller's choice (pkg/auth.WithVerifiedPublicOrigin).
	if err := auth.SetConfiguredPublicOrigin(appBase); err != nil {
		return nil, fmt.Errorf("application: APP_BASE_URL: %w", err)
	}
	var workerEmailOutbox *email.Outbox
	var emailWorker *jobs.Worker
	if emailConfig.sender == nil {
		// No outbox, but links handed to an administrator still need the
		// canonical origin.
		service.SetEmailOutbox(nil, appBase)
		w.Warn("EMAIL DELIVERY DISABLED — EMAIL_PROVIDER=disabled: invitations and notifications send no email; an invitation's accept link is returned to the administrator who issues it")
	} else {
		templateStore := infra.NewPostgresTemplateStore(store)
		requestEmailOutbox, err := email.NewOutbox(store, templateStore, emailConfig.from)
		if err != nil {
			return nil, err
		}
		service.SetEmailOutbox(requestEmailOutbox, appBase)
		workerEmailOutbox, err = email.NewOutbox(jobStore, templateStore, emailConfig.from)
		if err != nil {
			return nil, err
		}
		if resend, ok := emailConfig.sender.(*email.ResendSender); ok {
			resendWebhook, err := resend.DeliveryWebhook(jobStore)
			if err != nil {
				return nil, err
			}
			adapters.RegisterHTTPRoute(email.ResendWebhookPath, resendWebhook)
		}
		emailJobHandler, err := email.NewJobHandler(emailConfig.sender)
		if err != nil {
			return nil, err
		}
		emailWorker, err = jobs.NewWorker(jobs.WorkerConfig{
			Store: jobStore, Queue: email.DeliveryQueue,
			Handler: emailJobHandler, RetryDelay: email.DeliveryRetryDelay,
		})
		if err != nil {
			return nil, err
		}
	}

	// Selecting the free plan is a first-party operation and must remain
	// available when Stripe is not configured (the default local/test setup).
	billingHTTPHandler := adapters.NewBillingHTTPHandler(service)
	adapters.RegisterHTTPRoute("/v1/billing/free-plan", billingHTTPHandler)

	// Billing: when Stripe is configured, wire its webhook plus the
	// authenticated checkout and portal endpoints. The auth-gateway's public-path
	// allowlist covers the webhook; user-facing actions are authenticated by the
	// person's own bearer, verified here.
	var stripeWebhookWorker *jobs.Worker
	var billingWorkerPool interface{ Close() }
	switch billingProvider {
	case "", "disabled":
		if os.Getenv("STRIPE_API_KEY") != "" || os.Getenv("STRIPE_WEBHOOK_SECRET") != "" {
			return nil, fmt.Errorf("billing: Stripe credentials are present while BILLING_PROVIDER is disabled")
		}
	case "stripe":
		stripeKey := strings.TrimSpace(os.Getenv("STRIPE_API_KEY"))
		whSecret := strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET"))
		if stripeKey == "" || whSecret == "" {
			return nil, fmt.Errorf("billing: STRIPE_API_KEY and STRIPE_WEBHOOK_SECRET are required when BILLING_PROVIDER=stripe")
		}
		stripeClient, err := billing.New(billing.Config{
			APIKey:  stripeKey,
			BaseURL: strings.TrimSpace(os.Getenv("STRIPE_API_BASE")),
		})
		if err != nil {
			return nil, fmt.Errorf("billing: %w", err)
		}
		billingBaseURL, err := configuredBillingBaseURL()
		if err != nil {
			return nil, err
		}
		workerPool, err := infra.NewBillingWorkerPool(ctx)
		if err != nil {
			return nil, fmt.Errorf("billing: configure worker database pool: %w", err)
		}
		billingWorkerPool = workerPool
		workerStore := pgbilling.New(workerPool)
		service.SetBillingRedirects(business.BillingRedirects{
			CheckoutSuccessURL: billingBaseURL + "/admin/billing/success?session_id={CHECKOUT_SESSION_ID}",
			CheckoutCancelURL:  billingBaseURL + "/admin/billing",
			PortalReturnURL:    billingBaseURL + "/admin/billing",
		})

		billingNotifier := &billingNotifier{
			outbox:        workerEmailOutbox,
			notifications: service,
			billingURL:    billingBaseURL + "/admin/billing",
		}

		adapters.RegisterHTTPRoute("/v1/billing/webhook", billing.NewHandler(billing.HandlerDeps{
			Producer:      jobStore,
			WebhookSecret: whSecret,
		}))
		stripeWebhookJobHandler, err := billing.NewStripeWebhookJobHandler(
			billing.NewProcessor(billing.ProcessorDeps{
				Store:    workerStore,
				Client:   stripeClient,
				Notifier: billingNotifier,
			}),
		)
		if err != nil {
			workerPool.Close()
			billingWorkerPool = nil
			return nil, err
		}
		stripeWebhookWorker, err = jobs.NewWorker(jobs.WorkerConfig{
			Store:      jobStore,
			Queue:      billing.StripeWebhookQueue,
			Handler:    stripeWebhookJobHandler,
			RetryDelay: billing.StripeWebhookRetryDelay,
		})
		if err != nil {
			workerPool.Close()
			billingWorkerPool = nil
			return nil, err
		}
		service.SetBillingClient(stripeClient)
		adapters.RegisterHTTPRoute("/v1/billing/checkout", billingHTTPHandler)
		adapters.RegisterHTTPRoute("/v1/billing/portal", billingHTTPHandler)
	default:
		return nil, fmt.Errorf("BILLING_PROVIDER must be disabled or stripe")
	}

	// Datasource ingestion (issues #274/#275): the leased worker that performs
	// off-request repo pulls runs whenever datasources are usable. It leases sync
	// requests enqueued by DatasourceService.SyncSource and walks the repo without
	// a request deadline, so a large repo can't time out the RPC and gets retry
	// backoff long enough to outlast a GitHub rate-limit window.
	datasourceSyncWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.DatasourceSyncRequestQueue,
		Handler:    service.NewDatasourceSyncJobHandler(),
		RetryDelay: business.DatasourceSyncRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// Privacy export/deletion (issue #539): the leased worker that drives a
	// configured privacy adapter. It runs whether or not one is wired — the
	// starter ships none — so a job enqueued by a runtime that had an adapter
	// dead-letters visibly here instead of sitting pending after the adapter is
	// removed.
	privacyWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.PrivacyWorkflowQueue,
		Handler:    service.NewPrivacyJobHandler(),
		RetryDelay: business.PrivacyWorkflowRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// The daily audit archive (issue #1296): a leased worker that writes one
	// complete UTC day of the whole platform's audit log to the configured
	// archive. Like the privacy worker it runs whether or not a destination is
	// wired, so a day enqueued by a runtime that had one dead-letters visibly
	// here instead of sitting pending after the key was cleared.
	auditArchiveWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.AuditArchiveQueue,
		Handler:    service.NewAuditArchiveJobHandler(),
		RetryDelay: business.AuditArchiveRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// The change-set compiler (issue #487): a leased worker that turns each raw
	// GitHub delivery — and each periodic/forced reconcile request — into a set of
	// per-file ingest ops, holding the source's decrypted token so all GitHub
	// calls carry it. The queue's per-source FIFO ordering key keeps one delivery
	// in flight per source, so a source's cursor is read and advanced without a
	// second delivery racing it.
	datasourceDeliveryWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.DatasourceDeliveryQueue,
		Handler:    service.NewDatasourceDeliveryJobHandler(),
		RetryDelay: business.DatasourceSyncRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// The GitHub App installation reconciler (issue #691): it leases each
	// verified App-level delivery and re-derives the affected sources' access
	// from GitHub, rather than acting on what the delivery claimed.
	datasourceInstallationWorker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store:      jobStore,
		Queue:      business.DatasourceInstallationQueue,
		Handler:    service.NewDatasourceInstallationJobHandler(),
		RetryDelay: business.DatasourceSyncRetryDelay,
	})
	if err != nil {
		return nil, err
	}

	// The inbound GitHub push webhook is an unauthenticated, un-rate-limited edge
	// that resolves a per-source signing secret from the credential store (a
	// control-plane DB read) on every request. It is opt-in per deployment so a
	// deployment not using datasources exposes no such surface; once enabled, a
	// source added through the SDK is live with no redeploy. Receipt verifies
	// X-Hub-Signature-256 and persists the raw delivery to the jobs inbox under
	// the GitHub delivery id; the documents ingest service consumes it — saas owns
	// connection, documents owns ingest. The switch is a declared key of the
	// github-app configuration group, so a deployment turns it on from its own
	// configuration rather than from an environment variable nothing declares.
	//
	// Whether it is mounted is also told to the service, from here rather than
	// from where the rest of the datasource configuration is read, so the fact a
	// client is shown ("this source has live delivery") cannot drift from whether
	// an endpoint exists to deliver it. A per-source signing secret verifies
	// nothing when nothing is listening.
	perSourceWebhookMounted := strings.EqualFold(
		strings.TrimSpace(workspaceEnv("github-app", "DATASOURCE_GITHUB_WEBHOOK_ENABLED")), "true")
	service.SetDatasourceWebhookReceiverMounted(perSourceWebhookMounted)
	if perSourceWebhookMounted {
		adapters.RegisterHTTPRoute(datasource.GitHubWebhookPath, datasource.NewHandler(
			datasource.GitHubWebhookPath,
			datasource.HandlerDeps{Producer: jobStore, Sources: datasourceSourceResolver{svc: service}},
		))
		w.Info("GitHub datasource webhook enabled")
	}

	// The App's own deliveries arrive at a second, App-wide endpoint, signed
	// with the registration's own secret. `installation` and
	// `installation_repositories` are delivered only to the App registration's
	// webhook URL, so neither the per-source path nor a per-source secret can
	// receive them. `push` is here for a related reason (issue #734): an
	// App-backed source authenticates through the installation and stores no
	// push secret, so the per-source receiver could never verify its pushes.
	// Mounting is gated on an actual registration, so a deployment that
	// registered no App exposes no such surface.
	if service.GitHubAppWebhookConfigured() {
		adapters.RegisterHTTPRoute(datasource.GitHubAppWebhookPath, datasource.NewAppHandler(
			datasource.AppHandlerDeps{Producer: jobStore, Registration: service},
		))
		w.Info("GitHub App webhook enabled")
	} else if service.GitHubAppConfigured() {
		// Half a registration is the dangerous shape: sources mint App tokens and
		// look healthy, while GitHub's lifecycle deliveries land on a route that
		// does not exist. Revocation then stays invisible for the life of a
		// cached token with nothing anywhere to say why.
		w.Warn("GitHub App registered without a webhook secret; installation lifecycle events cannot be verified and will not be received")
	}
	// Say the whole state once, at boot, whichever way it came out. "Is the
	// webhook configured on this environment?" was previously answerable only by
	// reading configuration on the box: a deployment with neither endpoint
	// mounted logged nothing at all, and every source on it looked the same as a
	// source on a deployment with both. A source is still kept current by the
	// periodic reconcile, so this is a statement of latency, not of breakage.
	if !service.GitHubAppWebhookConfigured() && !perSourceWebhookMounted {
		w.Info("no GitHub push endpoint is configured on this deployment; datasource content is refreshed by the periodic reconcile and by Sync now only")
	}

	// Start background data retention goroutine. Runs once on startup and
	// then every 24 hours, deleting records older than their configured
	// retention period. A run that fails in any part is an error, and sets
	// saas.retention.failing, which the alert pack watches: nobody reads the
	// log of a job that runs once a day.
	retentionMetrics, err := newRetentionTelemetry(otel.Meter("github.com/codefly-dev/module-platform-host/accounts"))
	if err != nil {
		return nil, fmt.Errorf("register retention metrics: %w", err)
	}
	retentionCtx, retentionCancel := context.WithCancel(ctx)
	go keepWorkContextKeyring(retentionCtx, service, workContextKeys)
	go func() {
		rw := wool.Get(retentionCtx).In("retention")
		runRetention := func() { runScheduledRetention(retentionCtx, service, retentionMetrics) }
		// Single-use replay markers expire with their token (≤ 15 min), so they
		// are swept far more often than the daily retention pass or they would
		// pile up for a day before reclamation.
		sweepReplay := func() {
			if n, err := service.PurgeExpiredWorkContextReplays(retentionCtx); err != nil {
				rw.Warn("replay marker sweep failed", wool.ErrField(err))
			} else if n > 0 {
				rw.Info("deleted records", wool.Field("count", n), wool.Field("kind", "work_context_replay"))
			}
		}

		// An export artifact stays reachable only for its authorized window; the
		// sweep asks the adapter to delete the stored object and drops the
		// reference once that window has closed.
		sweepPrivacyArtifacts := func() {
			if n, err := service.PurgeExpiredPrivacyArtifacts(retentionCtx); err != nil {
				rw.Warn("expired privacy artifact sweep failed", wool.ErrField(err))
			} else if n > 0 {
				rw.Info("deleted records", wool.Field("count", n), wool.Field("kind", "privacy_export_artifact"))
			}
		}

		// Replay durable revocations after transient marker-store failures.
		sweepSessionRevocations := func() {
			if err := service.ReconcileSessionRevocations(retentionCtx); err != nil {
				rw.Warn("session revocation publication failed; will retry", wool.ErrField(err))
			}
		}

		// Datasource reconcile (issue #487 §6): the production safety net for lost
		// webhooks and for local development without a public tunnel. Each sweep
		// enqueues a reconcile job for every active source whose schedule has
		// elapsed; the job does no provider work in the sweep itself.
		//
		// STOPGAP (issue #1112). The schedule this fires is also DECLARED, as a
		// trigger a composed module that executes declared work is meant to fire
		// (business/datasource_trigger.go). Nothing consumes that declaration
		// yet, so #1090's deletion of this sweep left no scheduled reconcile
		// running anywhere. It is restored until a composed runtime consumes
		// per-source triggers, and the deletion list is in
		// business/datasource_deliveries.go beside RunDatasourceReconcile. One
		// occurrence of the declared trigger admits
		// DatasourceService/ReconcileSource, which reaches exactly the engines
		// this sweep reaches.
		sweepReconcile := func() {
			if n, err := service.RunDatasourceReconcile(retentionCtx); err != nil {
				rw.Warn("datasource reconcile sweep failed", wool.ErrField(err))
			} else if n > 0 {
				rw.Info("enqueued datasource reconciles", wool.Field("count", n))
			}
		}

		// GitHub App installation re-check (issue #691): the same safety net, for
		// the half that webhooks alone cannot cover. Parking a source removes it
		// from the reconcile sweep above, so a restored installation whose
		// `unsuspend` delivery GitHub failed to hand over would leave that source
		// parked for good. This re-verifies installations that still hold one.
		// The sweep runs on the same tick, but each installation is only enqueued
		// once per re-check window, so the tick does not set the rate.
		sweepInstallationRecheck := func() {
			if n, err := service.RunGitHubInstallationRecheck(retentionCtx); err != nil {
				rw.Warn("github installation recheck sweep failed", wool.ErrField(err))
			} else if n > 0 {
				rw.Info("enqueued github installation rechecks", wool.Field("count", n))
			}
		}

		// The daily audit archive (issue #1296) offers every complete day in its
		// catch-up window; the enqueue is deduplicated by day, so a tick that
		// offers a day already archived costs one refused insert and nothing
		// else. The export itself runs in the leased worker, off this tick: an
		// object store that is slow or down must not hold the retention pass
		// that shares it.
		sweepAuditArchive := func() {
			if !service.AuditArchiveConfigured() {
				return
			}
			if n, err := service.ScheduleAuditArchive(retentionCtx, time.Now()); err != nil {
				rw.Warn("audit archive scheduling failed", wool.ErrField(err))
			} else if n > 0 {
				rw.Info("offered audit archive days", wool.Field("count", n))
			}
		}

		// Run once immediately on startup.
		runRetention()
		sweepReplay()
		sweepPrivacyArtifacts()
		sweepSessionRevocations()
		sweepReconcile()
		sweepInstallationRecheck()
		sweepAuditArchive()

		retentionTicker := time.NewTicker(24 * time.Hour)
		replayTicker := time.NewTicker(time.Hour)
		reconcileTicker := time.NewTicker(time.Minute)
		defer retentionTicker.Stop()
		defer replayTicker.Stop()
		defer reconcileTicker.Stop()
		for {
			select {
			case <-retentionCtx.Done():
				return
			case <-retentionTicker.C:
				runRetention()
				sweepAuditArchive()
			case <-replayTicker.C:
				sweepReplay()
				sweepPrivacyArtifacts()
			case <-reconcileTicker.C:
				sweepSessionRevocations()
				sweepReconcile()
				sweepInstallationRecheck()
			}
		}
	}()

	if selectedFixture != "" {
		installations, err := fixtures.SeedWithInstallations(ctx, service, selectedFixture)
		if err != nil {
			retentionCancel()
			return nil, err
		}
		// A declared installation names a target the composition delivers
		// after this boot, so it is performed after each delivery pass. A host
		// with no delivery surface offers no target to install.
		switch {
		case installations == nil:
		case solutionHostBindingReconciler != nil:
			solutionHostBindingReconciler.AfterEachPass(installations.Converge)
		default:
			w.Warn("the fixture declares installations and this host has no delivery surface (no SOLUTION_HOST_COORDINATE), so no target is offered and none is installed")
		}
	}
	if stripeWebhookWorker != nil {
		stripeWebhookWorker.Start(ctx)
	}
	if jobOperationsMonitor != nil {
		jobOperationsMonitor.Start(ctx)
	}
	if solutionHostBindingReconciler != nil {
		solutionHostBindingReconciler.Start(ctx)
	}
	if analyticsWorker != nil {
		analyticsWorker.Start(ctx)
	}
	if auditExportWorker != nil {
		auditExportWorker.Start(ctx)
	}
	if emailWorker != nil {
		emailWorker.Start(ctx)
	}
	webhookWorker.Start(ctx)
	datasourceSyncWorker.Start(ctx)
	privacyWorker.Start(ctx)
	auditArchiveWorker.Start(ctx)
	datasourceDeliveryWorker.Start(ctx)
	datasourceInstallationWorker.Start(ctx)
	if auditWarehouse != nil {
		stopAuditPublisher = auditWarehouse.StartPublisher(ctx)
	}
	eventRelayWorker.Start(ctx)
	followFanoutWorker.Start(ctx)

	return func() {
		sw := wool.Get(ctx).In("shutdown")
		if stripeWebhookWorker != nil {
			sw.Info("stopping Stripe webhook worker")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := stripeWebhookWorker.Shutdown(shutdownCtx); err != nil {
				sw.Warn("Stripe webhook worker shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		if analyticsWorker != nil {
			sw.Info("stopping product analytics export worker")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := analyticsWorker.Shutdown(shutdownCtx); err != nil {
				sw.Warn("product analytics worker shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		if auditExportWorker != nil {
			sw.Info("stopping audit export worker")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := auditExportWorker.Shutdown(shutdownCtx); err != nil {
				sw.Warn("audit export worker shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		if jobOperationsMonitor != nil {
			sw.Info("stopping durable job metrics monitor")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := jobOperationsMonitor.Shutdown(shutdownCtx); err != nil {
				sw.Warn("job metrics monitor shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		if solutionHostBindingReconciler != nil {
			sw.Info("stopping solution host binding reconciler")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := solutionHostBindingReconciler.Shutdown(shutdownCtx); err != nil {
				sw.Warn("solution host binding reconciler shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		if emailWorker != nil {
			sw.Info("stopping email delivery worker")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := emailWorker.Shutdown(shutdownCtx); err != nil {
				sw.Warn("email delivery worker shutdown timed out", wool.ErrField(err))
			}
			cancel()
		}
		sw.Info("stopping outbound webhook worker")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := webhookWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("outbound webhook worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping privacy workflow worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := privacyWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("privacy workflow worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping datasource sync worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := datasourceSyncWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("datasource sync worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping datasource delivery worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := datasourceDeliveryWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("datasource delivery worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping datasource installation worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := datasourceInstallationWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("datasource installation worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping domain-event relay worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := eventRelayWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("domain-event relay worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("stopping follow fan-out worker")
		shutdownCtx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		if err := followFanoutWorker.Shutdown(shutdownCtx); err != nil {
			sw.Warn("follow fan-out worker shutdown timed out", wool.ErrField(err))
		}
		cancel()
		sw.Info("closing outbound webhook projection database pool")
		webhookProjectionPool.Close()
		sw.Info("closing generic job worker database pool")
		jobWorkerPool.Close()
		if billingWorkerPool != nil {
			sw.Info("closing Stripe projection database pool")
			billingWorkerPool.Close()
		}
		sw.Info("stopping retention goroutine")
		retentionCancel()
		sw.Info("closing audit emitter")
		auditEmitter.Close()
		if stopAuditPublisher != nil {
			stopAuditPublisher()
			closeAuditWarehouse()
		}
		sw.Info("audit emitter closed")
		if closeCache != nil {
			sw.Info("closing redis cache")
			if err := closeCache(); err != nil {
				sw.Warn("redis cache close failed", wool.ErrField(err))
			} else {
				sw.Info("redis cache closed")
			}
		}
		if objectStorage != nil {
			_ = objectStorage.Close()
		}
		sw.Info("closing store")
		store.Close()
		sw.Info("store closed")
		traceShutdownCtx, cancelTraceShutdown := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelTraceShutdown()
		if err := codefly.ShutdownTelemetry(traceShutdownCtx); err != nil {
			sw.Warn("OTEL shutdown failed", wool.ErrField(err))
		}
		if otelMetricProvider != nil {
			sw.Info("flushing OTEL metrics provider")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := otelMetricProvider.Shutdown(shutdownCtx); err != nil {
				sw.Warn("OTEL metrics shutdown failed", wool.ErrField(err))
			}
		}
	}, nil
}

func configuredAnalyticsSink() (analytics.Destination, bool, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PRODUCT_ANALYTICS_MODE"))) {
	case "", "disabled":
		return analytics.NoopSink{}, false, nil
	case "noop":
		return analytics.NoopSink{}, true, nil
	case "posthog":
		sink, err := analytics.NewPostHog(analytics.PostHogConfig{
			APIKey:         os.Getenv("POSTHOG_PROJECT_API_KEY"),
			PersonalAPIKey: os.Getenv("POSTHOG_PERSONAL_API_KEY"),
			ProjectID:      os.Getenv("POSTHOG_PROJECT_ID"),
			Host:           os.Getenv("POSTHOG_HOST"),
			APIHost:        os.Getenv("POSTHOG_API_HOST"),
		})
		if err != nil {
			return nil, false, err
		}
		return sink, true, nil
	default:
		return nil, false, fmt.Errorf("PRODUCT_ANALYTICS_MODE must be disabled, noop, or posthog")
	}
}

type auditSinkMode int

const (
	auditSinkPostgres auditSinkMode = iota
	auditSinkBoth
	auditSinkWarehouse
)

func validateAuditArchiveMode(mode auditSinkMode, prefix string) error {
	if mode == auditSinkWarehouse && prefix != "" {
		return errors.New("warehouse audit cannot finalize immutable daily archives while committed events await publication; clear audit-archive/AUDIT_ARCHIVE_URI or use PostgreSQL audit storage")
	}
	return nil
}

// configuredAuditSink selects the audit backend. "postgres" (default) keeps the
// durable emitter alone. "both" adds an asynchronous tee to an external
// warehouse while Postgres stays the atomic source of truth. "external" is
// rejected: an external destination cannot join the audit transaction, so it
// cannot replace the durable emitter without forfeiting audit/webhook
// atomicity — a deliberate posture we refuse to let a config value break.
func configuredAuditSink() (auditSinkMode, business.ExternalAuditSink, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AUDIT_SINK"))) {
	case "", "postgres":
		return auditSinkPostgres, nil, nil
	case "warehouse":
		return auditSinkWarehouse, nil, nil
	case "both":
		sink, err := configuredExternalAuditSink()
		if err != nil {
			return auditSinkPostgres, nil, err
		}
		return auditSinkBoth, sink, nil
	case "external":
		return auditSinkPostgres, nil, fmt.Errorf(
			"AUDIT_SINK=external is not permitted: Postgres is the atomic source of truth and an external destination cannot join its transaction; use AUDIT_SINK=both to tee to the external sink")
	default:
		return auditSinkPostgres, nil, fmt.Errorf("AUDIT_SINK must be postgres, warehouse or both")
	}
}

func configuredExternalAuditSink() (business.ExternalAuditSink, error) {
	endpoint := strings.TrimSpace(os.Getenv("AUDIT_EXTERNAL_URL"))
	if endpoint == "" {
		return nil, fmt.Errorf("AUDIT_SINK=both requires AUDIT_EXTERNAL_URL for the external audit destination")
	}
	return business.NewHTTPAuditSink(business.HTTPAuditSinkConfig{
		Endpoint: endpoint,
		Token:    strings.TrimSpace(os.Getenv("AUDIT_EXTERNAL_TOKEN")),
	})
}

// anonymousEndpointsUnprotected reports whether the four anonymous endpoints
// have NO app-layer throttle: abuse protection disabled AND no rate limiter
// wired (no Redis). Either guard alone is a backstop; only the combination
// leaves them open.
// retryFollowSubscriptions re-attempts follow subscription materialization
// until it lands. A host with no subscription receives no followable event, and
// that loss is invisible at runtime — this is what closes the gap left by a
// database outage during boot without holding the service hostage to it. It
// backs off so a sustained outage does not become sustained load, and reports
// every attempt so the gap stays visible while it is open.
func retryFollowSubscriptions(ctx context.Context, service *business.Service) {
	const maxDelay = 5 * time.Minute
	delay := 5 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if err := service.MaterializeFollowSubscriptions(ctx); err != nil {
			wool.Get(ctx).In("follows").Warn(
				"retrying follow subscription materialization", wool.ErrField(err))
			if delay < maxDelay {
				delay *= 2
			}
			continue
		}
		wool.Get(ctx).In("follows").Info("follow subscriptions materialized after retry")
		return
	}
}

func anonymousEndpointsUnprotected(abuseDisabled, rateLimiterWired bool) bool {
	return abuseDisabled && !rateLimiterWired
}

func configuredAbuseVerifier() (abuse.Verifier, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("ABUSE_PROTECTION_MODE")))
	secret := strings.TrimSpace(os.Getenv("TURNSTILE_SECRET_KEY"))
	switch mode {
	case "", "disabled":
		if secret != "" {
			return nil, fmt.Errorf("abuse: Turnstile secret is present while ABUSE_PROTECTION_MODE is disabled")
		}
		return abuse.DisabledVerifier{}, nil
	case "turnstile":
		allowed := strings.Split(os.Getenv("TURNSTILE_ALLOWED_HOSTNAMES"), ",")
		return abuse.NewTurnstileVerifier(abuse.TurnstileConfig{
			SecretKey:        secret,
			VerifyURL:        strings.TrimSpace(os.Getenv("TURNSTILE_VERIFY_URL")),
			AllowedHostnames: allowed,
		})
	default:
		return nil, fmt.Errorf("ABUSE_PROTECTION_MODE must be disabled or turnstile")
	}
}

func configuredMFAStepUpMaxAge() (time.Duration, error) {
	raw := strings.TrimSpace(workspaceEnv("security", "MFA_STEP_UP_MAX_AGE"))
	if raw == "" {
		return auth.DefaultRecentStepUpMaxAge, nil
	}
	maxAge, err := time.ParseDuration(raw)
	if err != nil || maxAge <= 0 || maxAge > 24*time.Hour {
		return 0, fmt.Errorf("MFA_STEP_UP_MAX_AGE must be a positive Go duration no greater than 24h")
	}
	return maxAge, nil
}

// centralEnforcementMode is the request-time central RBAC admission a
// deployment selected. It is an enum rather than a bool so the boot can tell
// "nobody configured this" from "an operator asked for classify-only": the two
// now mean different things, and collapsing them onto an unset value is exactly
// how the classify-only reading became every deployment's default.
type centralEnforcementMode uint8

const (
	// centralEnforcementEnforce denies at admission. It is the default.
	centralEnforcementEnforce centralEnforcementMode = iota
	// centralEnforcementShadow classifies only and denies nothing. It is
	// reachable only by naming it in the configuration.
	centralEnforcementShadow
)

// Enforcing reports whether the interceptors hard-deny.
func (m centralEnforcementMode) Enforcing() bool { return m == centralEnforcementEnforce }

// configuredCentralEnforcement selects request-time central RBAC admission from
// the security configuration. An unset value enforces: the central tenant floor
// is a redundant floor beneath the per-call authority Check and the handlers'
// own require* sites, so a deployment that says nothing gets the stricter of the
// two readings rather than the weaker one. "shadow" is an explicit opt-out that
// the boot warns about by name; any other value fails the boot so a typo cannot
// silently leave enforcement off.
func configuredCentralEnforcement() (centralEnforcementMode, error) {
	switch strings.ToLower(strings.TrimSpace(workspaceEnv("security", "RBAC_CENTRAL_ENFORCEMENT"))) {
	case "", "enforce":
		return centralEnforcementEnforce, nil
	case "shadow":
		return centralEnforcementShadow, nil
	default:
		return centralEnforcementEnforce, fmt.Errorf(`RBAC_CENTRAL_ENFORCEMENT must be "shadow" or "enforce"`)
	}
}

// maxGatewayRotationWindow is the furthest ahead a previous gateway credential
// may expire. The window only has to outlast one auth-gateway rollout, and
// until it closes the old value can assert any identity to accounts.
const maxGatewayRotationWindow = 24 * time.Hour

// gatewayTrust is the gateway credential accounts accepts, and during a
// rotation the previous one with the instant it stops being accepted.
type gatewayTrust struct {
	current           string
	previous          string
	previousExpiresAt time.Time
}

// configuredGatewayTrust reads the gateway-trust group. A previous credential
// must differ from the current one and carry an RFC 3339
// CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT after now and at most
// maxGatewayRotationWindow ahead; anything else fails the boot, so a
// rotated-out credential cannot keep its authority because nobody cleared the
// slot. An expiry with no previous credential bounds nothing and is ignored.
func configuredGatewayTrust(now time.Time) (gatewayTrust, error) {
	trust := gatewayTrust{
		current:  workspaceEnv("gateway-trust", "CODEFLY_GATEWAY_TOKEN"),
		previous: workspaceEnv("gateway-trust", "CODEFLY_GATEWAY_TOKEN_PREVIOUS"),
	}
	if trust.previous == "" {
		return trust, nil
	}
	if trust.previous == trust.current {
		return gatewayTrust{}, fmt.Errorf("gateway-trust: CODEFLY_GATEWAY_TOKEN_PREVIOUS must differ from CODEFLY_GATEWAY_TOKEN")
	}
	raw := strings.TrimSpace(workspaceEnv("gateway-trust", "CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT"))
	if raw == "" {
		return gatewayTrust{}, fmt.Errorf("gateway-trust: CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT is required while CODEFLY_GATEWAY_TOKEN_PREVIOUS is set")
	}
	expiresAt, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return gatewayTrust{}, fmt.Errorf("gateway-trust: CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT must be an RFC 3339 timestamp")
	}
	if !now.Before(expiresAt) {
		return gatewayTrust{}, fmt.Errorf("gateway-trust: CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT has passed; clear CODEFLY_GATEWAY_TOKEN_PREVIOUS")
	}
	if expiresAt.After(now.Add(maxGatewayRotationWindow)) {
		return gatewayTrust{}, fmt.Errorf("gateway-trust: CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT must be no more than %.0fh ahead", maxGatewayRotationWindow.Hours())
	}
	trust.previousExpiresAt = expiresAt
	return trust, nil
}

func configuredSessionPolicy() (auth.SessionPolicy, error) {
	policy := auth.DefaultSessionPolicy()
	parseDuration := func(name string, fallback time.Duration) (time.Duration, error) {
		raw := strings.TrimSpace(workspaceEnv("security", name))
		if raw == "" {
			return fallback, nil
		}
		value, err := time.ParseDuration(raw)
		if err != nil {
			return 0, fmt.Errorf("%s must be a valid Go duration", name)
		}
		return value, nil
	}

	var err error
	policy.AbsoluteLifetime, err = parseDuration("SESSION_ABSOLUTE_LIFETIME", policy.AbsoluteLifetime)
	if err != nil {
		return auth.SessionPolicy{}, err
	}
	policy.IdleTimeout, err = parseDuration("SESSION_IDLE_TIMEOUT", policy.IdleTimeout)
	if err != nil {
		return auth.SessionPolicy{}, err
	}
	if raw := strings.TrimSpace(workspaceEnv("security", "SESSION_MAX_ACTIVE_DEVICES")); raw != "" {
		policy.MaxActiveDevices, err = strconv.Atoi(raw)
		if err != nil {
			return auth.SessionPolicy{}, fmt.Errorf("SESSION_MAX_ACTIVE_DEVICES must be an integer")
		}
	}
	if err := policy.Validate(); err != nil {
		return auth.SessionPolicy{}, fmt.Errorf("invalid session policy: %w", err)
	}
	if policy.AbsoluteLifetime < time.Hour || policy.AbsoluteLifetime > 365*24*time.Hour {
		return auth.SessionPolicy{}, fmt.Errorf("SESSION_ABSOLUTE_LIFETIME must be between 1h and 8760h")
	}
	if policy.IdleTimeout < 5*time.Minute {
		return auth.SessionPolicy{}, fmt.Errorf("SESSION_IDLE_TIMEOUT must be at least 5m")
	}
	if policy.MaxActiveDevices > 100 {
		return auth.SessionPolicy{}, fmt.Errorf("SESSION_MAX_ACTIVE_DEVICES must not exceed 100")
	}
	return policy, nil
}

// configuredTokenIssuer is the `iss` every access token carries: the
// operator-configured public base URL, or the pre-metadata literal when no base
// URL is configured.
//
// RFC 8414 §2 requires an authorization server's issuer to be an https URL, so
// a deployment that publishes metadata must mint that URL — otherwise a client
// that discovered the metadata and then verified `iss` against it refuses every
// token. A deployment with no base URL publishes no metadata (the document
// would name URLs it cannot vouch for), so the literal is safe there: there is
// no published issuer for it to contradict.
func configuredTokenIssuer() (string, error) {
	base, err := configuredApplicationBaseURL()
	if err != nil {
		return "", err
	}
	if base == "" {
		return business.LegacyTokenIssuer, nil
	}
	return base, nil
}

// oauthIssuerOf is the issuer the authorization server PUBLISHES, which is the
// token issuer unless that is the literal — a literal is not a usable RFC 8414
// issuer, and publishing one would send a conforming client to
// `saas-starter/.well-known/...`. Empty means no metadata is published at all.
func oauthIssuerOf(tokenIssuer string) string {
	if tokenIssuer == business.LegacyTokenIssuer {
		return ""
	}
	return tokenIssuer
}

func configuredApplicationBaseURL() (string, error) {
	raw := strings.TrimSpace(applicationEnv("APP_BASE_URL"))
	if raw == "" {
		return "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Opaque != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("application: APP_BASE_URL must be an exact http(s) origin")
	}
	if parsed.Scheme != "https" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" {
		return "", fmt.Errorf("application: APP_BASE_URL must use https outside local development")
	}
	// The value must also survive the function that will CANONICALIZE it at request
	// time. The checks above are url.Parse plus field rules; pkg/auth uses IDNA. Two
	// validators for one value meant an origin boot accepted and every request then
	// refused — the cell started green and no authentication worked, because
	// WithVerifiedPublicOrigin could not canonicalize what was configured
	// (R1019-N12/f1). One validator decides.
	if _, err := auth.CanonicalPublicOrigin(strings.TrimSuffix(raw, "/")); err != nil {
		return "", fmt.Errorf(
			"application: APP_BASE_URL is not an origin this service can use (%w): it is the "+
				"value every OAuth redirect, relying-party origin, emailed link and same-origin "+
				"comparison is bound to, so it has to be one this host can compare", err)
	}
	// The RAW value is returned, not the canonical one. It is also the token issuer and
	// the published authorization-server metadata, where the spelling is part of the
	// contract a verifier compares exactly — canonicalizing here would silently change
	// `iss` for any deployment whose configured origin carries, say, an explicit :443.
	return strings.TrimSuffix(raw, "/"), nil
}

func configuredBillingBaseURL() (string, error) {
	return configuredApplicationBaseURL()
}

func configuredWebAuthn() (rpID, displayName string, origins []string, err error) {
	rpID = strings.TrimSpace(workspaceEnv("security", "WEBAUTHN_RP_ID"))
	if rpID == "" || strings.ContainsAny(rpID, "/:") {
		return "", "", nil, fmt.Errorf("WEBAUTHN_RP_ID must be a host name without scheme or port")
	}
	displayName = strings.TrimSpace(workspaceEnv("security", "WEBAUTHN_RP_DISPLAY_NAME"))
	if displayName == "" {
		displayName = "Platform Host"
	}
	for _, raw := range strings.Split(workspaceEnv("security", "WEBAUTHN_RP_ORIGINS"), ",") {
		origin := strings.TrimSpace(raw)
		if origin == "" {
			continue
		}
		parsed, parseErr := url.Parse(origin)
		if parseErr != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", "", nil, fmt.Errorf("WEBAUTHN_RP_ORIGINS contains invalid origin %q", origin)
		}
		origins = append(origins, strings.TrimSuffix(origin, "/"))
	}
	return rpID, displayName, origins, nil
}

// buildProviderStack returns the (TokenValidator, Exchanger) pair
// selected by the Codefly `identity` workspace configuration. Supported values:
//
//	fixture    — DevValidator reading the explicitly selected Codefly fixture.
//	             No exchanger (no OAuth code flow). Used for local iteration.
//	workos     — oidc.Validator + oidc.Exchanger preconfigured for
//	             WorkOS through the same generic identity contract.
//	oidc       — any spec-compliant OpenID Connect provider (Okta,
//	             PingFederate, Entra, Keycloak, …), configured entirely
//	             from discovery plus the IDENTITY_* contract.
//	auth0      — generic OIDC flow with Auth0 defaults.
//	google     — generic OIDC flow with Google defaults.
//
// Any other non-empty value is a generic OpenID Connect provider named by
// IDENTITY_PROVIDER (so two enterprise IdPs occupy distinct user_identities
// (provider, provider_id) namespaces) but only when the operator opts in with
// IDENTITY_GENERIC_OIDC=true. Empty, incomplete, and undeclared-unknown
// configurations return an error so the service cannot start with an ambiguous
// authentication boundary.
// workspaceEnv reads a key from a named Codefly workspace configuration,
// including its secret namespace, and falls back to a plain process variable
// for deployments that do not use Codefly's configuration provider.
// configuredSolutionHostBindingReconciler builds the declared-presence
// reconciler and mounts the delivery endpoint, or returns nil when this host
// answers for no coordinate (issue #952).
//
// SOLUTION_HOST_COORDINATE is the ONE declaration that turns the surface on,
// and it is the coordinate the operator declared on the environment the renderer
// read. It is never derived here, because a coordinate this host invented would
// match nothing delivery ever wrote. With no coordinate there is no
// declared-presence surface at all: no reconciler, no delivery endpoint, and
// no new solution presence can be reconciled.
//
// THE SOURCE IS THE DURABLE INBOX AND NOTHING ELSE. It was a directory — a
// projected ConfigMap volume named by a workspace setting — and both that gate
// and the directory reader are gone. The directory could not be the desired set, for a
// reason that is a defect rather than a preference: a mount is the CURRENT set,
// so a document that arrived, was recorded as desired, failed to apply and then
// disappeared from the mount was never retried. The host had recorded that
// delivery wanted something and had no way to want it again. The mount also
// dropped the carrier, so a restore could not re-verify what it had accepted.
//
// Worse, while the gate existed the inbox was DEAD CODE in every deployment:
// unset meant no reconciler, no verifier and no delivery endpoint, and set meant
// the source was the mount — so the table migration 24 creates was written by
// the endpoint and read by nothing. Deleting the gate is what makes the inbox
// the only path, and there is now exactly one: a carrier is POSTed, verified on
// receipt, persisted, and re-verified by every reconcile pass that reads it.
//
// SOLUTION_HOST_BINDING_INTERVAL is optional and exists for a deployment that
// wants a tighter convergence bound than the default.
//
// WHERE the trust root and the allowlist are read from is NOT configurable. It
// is `infra.SolutionHostTrustAnchorPath`, a constant, and there is deliberately
// no environment value for it — see that constant for why an env var was a hole
// rather than a convenience. In short: workspace environment is delivered by the
// composition, so an overridable path lets a composition choose the anchor its
// own documents are checked against, and no amount of checking downstream
// recovers from that.
//
// The allowlist and the domains it grants come from ONE document at that path.
// When the domains lived in this environment instead, a deployer who could set
// the environment could widen what an accepted signer speaks for without
// touching the policy that was supposed to be independent of them.
func configuredSolutionHostBindingReconciler(
	service *business.Service, store *infra.PostgresStore,
) (*business.SolutionHostBindingReconciler, error) {
	coordinate := strings.TrimSpace(workspaceEnv("federation", "SOLUTION_HOST_COORDINATE"))
	if coordinate == "" {
		// NO DECLARED-PRESENCE SURFACE ALSO MEANS NO EXECUTION BINDING, and
		// that is the coherent answer rather than an oversight. A module's
		// workloads are read from delivered manifests, and a host with no
		// coordinate has no delivery endpoint to receive one — so
		// `SetExecutionBinding` is never called, and `BindExecution` answers
		// ErrExecutionUnbound for every caller. A module cannot mint here,
		// which is the fail-closed direction.
		return nil, nil
	}
	// The ownership domains this host accepts delivery from. Required with the
	// coordinate for the same reason the coordinate is: Core refuses a document
	// from an unstated domain, and without the declaration any delivery could
	// claim an unseen binding ID under a domain of its own choosing and own it
	// from then on — the applied record cannot bound a binding's FIRST
	// generation, because there is nothing yet to compare against.
	var domains []string
	for _, domain := range strings.Split(workspaceEnv("federation", "SOLUTION_HOST_OWNERSHIP_DOMAINS"), ",") {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, domain)
		}
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("SOLUTION_HOST_COORDINATE is declared without SOLUTION_HOST_OWNERSHIP_DOMAINS, so this host would accept a binding claimed under any domain a writer chose")
	}
	// THE TRUST ANCHOR MUST BE THERE, and its absence refuses the boot.
	//
	// Checked by name, first, and before anything else about verification is
	// read. A host that cannot verify a carrier must not start and claim to be
	// verifying: refusing per document instead makes "this host has no trust
	// root" and "delivery is shipping something bad" the same observable, and
	// those are the two facts an operator most needs to tell apart.
	//
	// First rather than somewhere inside the verifier, because the refusal an
	// operator reads has to name the thing that is missing. A policy value read
	// before this answered "SOLUTION_HOST_TRUST_POLICY is required" for a host
	// whose real problem was an unmounted anchor.
	if err := infra.RequireSolutionHostTrustAnchor(); err != nil {
		return nil, err
	}
	// The verifier owns the signer-to-domain mapping, and that is a change from
	// reading it out of SOLUTION_HOST_SIGNER_DOMAINS.
	//
	// Two reasons, both of which the adversarial reviews named. The env var's
	// key was a bare certificate SAN — no issuer, no repository, no ref — which
	// bakes a weaker allowlist shape into configuration: a SAN alone is accepted
	// from any issuer, and the same workflow path exists in every fork. And the
	// allowlist and the thing it authorizes were separable, so a deployer who
	// could set the environment could widen what an accepted signer speaks for
	// without touching the independently-delivered policy at all.
	//
	// Now both come from one document at a FIXED path, which a platform-owned
	// delivery path writes and neither delivery writer can.
	verifier, err := infra.NewSolutionHostBundleVerifier(
		infra.SolutionHostTrustPolicy(strings.TrimSpace(workspaceEnv("federation", "SOLUTION_HOST_TRUST_POLICY"))))
	if err != nil {
		return nil, err
	}
	// Every domain the policy grants a signer must be one this host accepts at
	// all. Refused BY NAME rather than intersected silently: a policy naming a
	// domain SOLUTION_HOST_OWNERSHIP_DOMAINS does not list is a disagreement
	// between two independently delivered documents, and quietly dropping the
	// entry reads exactly like a policy that works until the binding it was
	// meant to admit is withheld.
	domainsBySigner := verifier.SignerDomains()
	accepted := make(map[string]bool, len(domains))
	for _, domain := range domains {
		accepted[domain] = true
	}
	for signer, granted := range domainsBySigner {
		for _, domain := range granted {
			if !accepted[domain] {
				return nil, fmt.Errorf(
					"the verification policy lets signer %q deliver under ownership domain %q, which SOLUTION_HOST_OWNERSHIP_DOMAINS does not accept",
					signer, domain)
			}
		}
	}
	interval := business.SolutionHostBindingReconcileInterval
	if raw := strings.TrimSpace(workspaceEnv("federation", "SOLUTION_HOST_BINDING_INTERVAL")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("SOLUTION_HOST_BINDING_INTERVAL %q is not a positive duration", raw)
		}
		interval = parsed
	}
	// WHO HANDS OVER A MANIFEST, WHO READS APPLIED STATE, AND WHICH WORKLOAD
	// A MINTING PROCESS IS — answered by the environment's one mechanism. A
	// native `codefly run` names its anchor (CODEFLY_NATIVE_IDENTITY_ANCHOR) and
	// signs each process it started a credential of core's native mechanism;
	// core refuses that anchor inside a pod. Everywhere else the cluster's API
	// server reviews projected tokens.
	nativeAttester, err := native.LoadAttester()
	if err != nil {
		return nil, err
	}
	var (
		carrier    business.SolutionDeliveryCarrierAuthorizer
		reviewer   business.ExecutionReviewer
		namespaces business.ModuleNamespaceRule
	)
	// The module this host was composed as. Its namespace's `delivery`
	// account carries the host's own module envelope, under either profile.
	hostModule := strings.TrimSpace(os.Getenv(resources.ModulePrefix))
	if nativeAttester != nil {
		// The local profile is bound to THIS run's anchor, and until that is
		// proven the verifier admits no carrier. A native run's namespace is its
		// module: the bare rule.
		if err := verifier.ProveNativeRun(nativeAttester.Anchor().Fingerprint()); err != nil {
			return nil, err
		}
		identity := infra.NewNativeWorkloadIdentity(nativeAttester)
		namespaces = business.NativeModuleNamespaceRule()
		carrier, reviewer = identity, identity
	} else {
		// A host that cannot review a carrier's credential has no input at all;
		// saying so at boot beats a reconciler polling an inbox nothing writes.
		kubernetes, err := infra.NewKubernetesClient()
		if err != nil {
			return nil, fmt.Errorf("the declared-presence surface has no input: a delivered carrier is authorised by TokenReview, and this host cannot reach its api server: %w", err)
		}
		// A LOCAL PROFILE IS PROVEN AGAINST THIS CLUSTER BEFORE ANYTHING IS
		// ADMITTED, and a host that cannot prove it does not start (issue
		// #1063): the projected CA bundle must be exactly the pinned
		// certificate, and the API server reached under it alone must
		// authenticate this pod's own token. A deployed policy is bound to no
		// cluster and this does nothing; until it succeeds the verifier refuses
		// every carrier under a local policy.
		if err := verifier.ProveLocalCluster(context.Background(), kubernetes); err != nil {
			return nil, err
		}
		// THE CELL'S NAMESPACE RULE, read off this host's own placement: the
		// namespace it runs in and the module it was composed as. A host that
		// cannot read its own placement refuses to boot rather than authorise
		// against a guess.
		hostNamespace, err := kubernetes.Namespace()
		if err != nil {
			return nil, err
		}
		if namespaces, err = business.NewModuleNamespaceRule(hostNamespace, hostModule); err != nil {
			return nil, err
		}
		carrier, reviewer = infra.NewSolutionDeliveryCarrierCheck(kubernetes), kubernetes
	}
	keyVerifier, err := verifier.Verifier()
	if err != nil {
		return nil, err
	}
	service.SetModuleNamespaceRule(namespaces)
	service.SetSolutionDelivery(keyVerifier, store, carrier)
	service.SetSolutionDeliveryCoordinate(coordinate)
	service.SetAuthorityDocumentVerifier(verifier.VerifyAuthority)
	service.SetModuleEnvelopeDeliveryHost(hostModule)
	// Deliberately not routed at the gateway, and the asymmetry with the
	// credential mint is the reason. `POST /platform/_credential` is brokered by
	// the gateway because a solution runtime is an independently deployed
	// workload that must not reach accounts' internal listener. A delivery Job
	// is not that: it runs in-cluster as its module's `delivery` service
	// account, so routing it through the edge would put accounts-audience
	// tokens across the perimeter for no gain.
	//
	// codefly:gateway-route-exempt delivery is in-cluster and reaches accounts directly, never the public edge
	adapters.RegisterHTTPRoute(adapters.SolutionDeliveryPrefix, adapters.NewSolutionDeliveryHTTPHandler(service))

	// The AUTHORITY CEILING is the applied, signed module manifest: what the
	// composition delivers, verified against the pinned release keys, is what
	// a module holds, so a composition runs with no hand-written authority.
	// Where a platform super_admin has written a module envelope it narrows
	// that ceiling; every pass reads it from the store — never a file read once
	// here.
	reconciler, err := business.NewSolutionHostBindingReconciler(service, business.SolutionHostBindingReconcilerConfig{
		Source:     business.NewDeliveredSolutionHostBindings(service),
		Verifier:   keyVerifier,
		Coordinate: coordinate,
		Interval:   interval,
		Envelopes:  service,
	})
	if err != nil {
		return nil, err
	}
	// A delivery or an envelope write asks for a pass now, so what it changes
	// is in force within one pass instead of one interval.
	service.SetModuleRegistryPassTrigger(reconciler.Trigger)
	service.SetCompositionReconcile(reconciler.RunOnce)

	// EXECUTION-BOUND MINTING, wired here because this is where its inputs
	// exist: the reviewer is the environment's mechanism (a TokenReview of a
	// token the caller could not forge and the pod it names, or natively the
	// run's anchor and what the launcher vouches for), and the workloads it is
	// held against come from the manifests this reconciler applies. It is the
	// SAME mechanism that authorises a delivery carrier: one source, one place
	// a lost credential stops both halves.
	service.SetExecutionBinding(reviewer)
	return reconciler, nil
}

// configuredAuthorityEnforcement reads, from the federation group, the three
// things this host states of how delivered modules are protected: which
// modules it permits the in-process enforcement profile (none when empty),
// its ceiling on a method's declared freshness (the core's default of 60s
// when empty), and whether a delivery that serves methods must name a profile
// (not required when empty). A value that does not read fails the boot.
func configuredAuthorityEnforcement() (business.AuthorityEnforcement, error) {
	return business.ParseAuthorityEnforcement(
		workspaceEnv("federation", "AUTHORITY_IN_PROCESS_MODULES"),
		workspaceEnv("federation", "AUTHORITY_MAX_FRESHNESS"),
		workspaceEnv("federation", "AUTHORITY_REQUIRE_ENFORCEMENT"))
}

func workspaceEnv(configuration, key string) string {
	if value, err := codefly.For(codefly.Context()).WorkspaceValue(configuration, key); err == nil && value != "" {
		return value
	}
	return os.Getenv(key)
}

// newDurableJobMetricsMonitor builds the durable job-operations metrics monitor
// only when OTEL metrics are enabled (metricsEnabled mirrors a non-nil
// otelMetricProvider, i.e. the cell has a collector). When metrics are disabled the
// global meter is a no-op, so a monitor would poll the job store every interval
// only to record into instruments nothing can read; returning a nil monitor lets
// the caller's Start/Shutdown nil-checks skip that background work entirely.
func newDurableJobMetricsMonitor(metricsEnabled bool, source jobs.Operations) (*jobs.OperationsMonitor, error) {
	if !metricsEnabled {
		return nil, nil
	}
	return jobs.NewOperationsMonitor(
		source,
		otel.Meter("github.com/codefly-dev/module-platform-host/job-operations"),
		30*time.Second,
	)
}

// identityEnv is intentionally Codefly-only. Local dogfood, tests, and
// deployments all select a workspace configuration profile; raw process
// variables must not become a second, divergent identity authority.
func identityEnv(key string) string {
	value, _ := codefly.For(codefly.Context()).WorkspaceValue("identity", key)
	return value
}

// identityProviderSecret reads a credential that authenticates THIS HOST to the
// identity provider, from the `identity-provider` group only accounts declares.
//
// They used to live in `identity`, which the frontend declares too — it renders
// the login page from that group's public facts, the issuer and the client id —
// so a deployment putting the provider's credentials there delivered them to the
// frontend as well, which reads neither. A public-facing process holding the
// provider's administration credential widens what a frontend compromise is worth,
// for nothing.
//
// The read falls back to `identity` while a deployment still holds them there, and
// says so once per key: the group a value is delivered under is the composition's
// to change, and a hard cutover here would take sign-in down on every cell between
// this landing and that edit. The fallback goes when the cells have moved — until
// then, the warning is how an operator knows one has not.
func identityProviderSecret(key string) string {
	destination, _ := codefly.For(codefly.Context()).WorkspaceValue("identity-provider", key)
	legacy := identityEnv(key)

	// A PROVISIONED destination value always wins.
	//
	// "Provisioned" has to exclude the placeholder this module ships in the new
	// group's local defaults, and that is the whole of what this gets right:
	// hasConfiguredValue rejects only the literal REPLACE_ME, so the shipped
	// default read as configured and overrode a real value still delivered under
	// `identity` — defeating the migration fallback precisely on the cells that
	// have not migrated yet, which are the only ones that need it.
	if isProvisionedCredential(destination) {
		return destination
	}
	if isProvisionedCredential(legacy) {
		reportIdentityProviderSecretStillInIdentityGroup(key)
		return legacy
	}
	// Neither group holds a provisioned value: local development, where the
	// shipped placeholder IS the intended value. Prefer the destination group so a
	// developer edits the group this service now declares.
	if strings.TrimSpace(destination) != "" {
		return destination
	}
	return legacy
}

// isProvisionedCredential reports whether a value is one an operator supplied, as
// opposed to a placeholder this module ships or an unset key. It is the selection
// rule for a credential that is moving between configuration groups: a shipped
// default must not count as the destination being ready.
func isProvisionedCredential(value string) bool {
	return hasConfiguredValue(value) && !looksLikeShippedPlaceholder(value)
}

var identityProviderSecretWarned sync.Map

func reportIdentityProviderSecretStillInIdentityGroup(key string) {
	if _, loaded := identityProviderSecretWarned.LoadOrStore(key, true); loaded {
		return
	}
	wool.Get(context.Background()).In("identityProviderSecret").Warn(
		"an identity-provider credential is still delivered under the `identity` group, which the frontend also declares; move it to `identity-provider`, which only this service declares",
		wool.Field("key", key))
}

// applicationEnv is also Codefly-only. Local product origins and bootstrap
// identity must come from the selected workspace configuration, never from an
// ambient shell file that can disagree with the browser runtime.
func applicationEnv(key string) string {
	value, _ := codefly.For(codefly.Context()).WorkspaceValue("application", key)
	return value
}

func configuredAuthProvider(selectedFixture string) string {
	provider := strings.ToLower(strings.TrimSpace(identityEnv("IDENTITY_PROVIDER")))
	switch provider {
	case "fixture", "dev":
		if selectedFixture == "" {
			return "fixture"
		}
		return "dev"
	default:
		return provider
	}
}

func hasConfiguredValue(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && !strings.EqualFold(value, "REPLACE_ME")
}

func configuredOAuthRedirectURIs() []string {
	raw := identityEnv("IDENTITY_ALLOWED_REDIRECT_URIS")
	parts := strings.Split(raw, ",")
	redirectURIs := make([]string, 0, len(parts))
	for _, part := range parts {
		if redirectURI := strings.TrimSpace(part); redirectURI != "" {
			redirectURIs = append(redirectURIs, redirectURI)
		}
	}
	return redirectURIs
}

func buildOAuthRequestPolicy(provider string) (*auth.OAuthRequestPolicy, error) {
	return auth.NewOAuthRequestPolicy(provider, configuredOAuthRedirectURIs())
}

// buildDiscoveredOIDCStack configures an identity provider entirely from
// workspace configuration plus the provider's own OpenID metadata.
//
// The issuer, key set and token endpoint are facts the provider publishes at
// /.well-known/openid-configuration, so they are discovered rather than
// compiled in. Hardcoding them per provider is how this service ended up
// rejecting every WorkOS token with "issuer mismatch" after a successful code
// exchange — the constant was wrong in Go and no configuration could fix it.
//
// Discovery is skipped only when the operator has pinned everything it would
// supply: both IDENTITY_JWKS_URL and IDENTITY_TOKEN_URL, with IDENTITY_ISSUER as
// the expected `iss`. That is the escape hatch for air-gapped environments that
// cannot reach the well-known endpoint — otherwise a partial pin still discovers
// the rest, and any discovery outage fails startup closed rather than guessing.
func buildDiscoveredOIDCStack(provider string) (auth.TokenValidator, business.CodeExchanger, error) {
	// WorkOS validates its own access token, which binds to the application via a
	// non-standard client_id claim rather than aud == client id (see the oidc
	// validator and the WorkOS exchanger). Defaulting the audience to the client
	// id here would reject every WorkOS access token, so the binding stays
	// operator-configured (Audience or ClientIDClaim) as it is today.
	validator, tokenURL, clientID, clientSecret, err := discoverOIDCValidator(provider, false)
	if err != nil {
		return nil, nil, err
	}
	exchanger, err := workosauth.NewExchanger(workosauth.Config{
		TokenURL:     tokenURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Validator:    validator,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("initialize %s exchanger: %w", provider, err)
	}
	return validator, exchanger, nil
}

// buildGenericOIDCStack configures any spec-compliant OpenID Connect provider
// (Okta, PingFederate, Azure AD/Entra, Keycloak, …) from discovery plus the
// Codefly `identity` workspace configuration. It shares WorkOS's discovery and
// JWKS validation but pairs them with the standard OAuth 2.0 code-grant
// exchanger rather than the WorkOS authenticate adapter, which reads the
// verified email from a WorkOS-specific response shape no other IdP returns.
//
// provider is the configured IDENTITY_PROVIDER value; it is recorded on each
// identity as user_identities.provider. Two distinct enterprise IdPs avoid
// colliding in that namespace by selecting distinct IDENTITY_PROVIDER values
// (e.g. "okta", "ping"), each routed here. Using the same string the browser
// sends and the OAuth request policy enforces is required: authenticateWithCode
// rejects a login whose token provider disagrees with the request provider.
func buildGenericOIDCStack(provider string) (auth.TokenValidator, business.CodeExchanger, error) {
	// The generic stack validates a standard OIDC id_token (preferred over the
	// access token in authenticateWithCode), whose aud is the client id, so a
	// minimally-configured provider can default its audience binding to it.
	validator, tokenURL, clientID, clientSecret, err := discoverOIDCValidator(provider, true)
	if err != nil {
		return nil, nil, err
	}
	exchanger, err := oidc.NewExchanger(oidc.ExchangerConfig{
		TokenURL:     tokenURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("initialize %s exchanger: %w", provider, err)
	}
	return validator, oidc.AsBusinessExchanger(exchanger), nil
}

// discoverOIDCValidator builds the JWKS validator and resolves the token
// endpoint shared by every discovery-driven provider. provider is the
// configured IDENTITY_PROVIDER value: it is written to Claims.Provider (and thus
// user_identities.provider) and named in error messages. It is deliberately the
// same string the browser sends and the OAuth request policy enforces, so the
// two can never disagree at login.
func discoverOIDCValidator(provider string, defaultAudienceToClientID bool) (validator auth.TokenValidator, tokenURL, clientID, clientSecret string, err error) {
	clientID = identityEnv("IDENTITY_CLIENT_ID")
	clientSecret = identityProviderSecret("IDENTITY_CLIENT_SECRET")
	issuer := identityEnv("IDENTITY_ISSUER")
	if !hasConfiguredValue(clientID) || !hasConfiguredValue(clientSecret) {
		return nil, "", "", "", fmt.Errorf(
			"identity provider %s requires IDENTITY_CLIENT_ID and IDENTITY_CLIENT_SECRET", provider)
	}
	if !hasConfiguredValue(issuer) {
		return nil, "", "", "", fmt.Errorf(
			"identity provider %s requires IDENTITY_ISSUER to discover provider metadata", provider)
	}

	// Start from any explicitly pinned endpoints; discovery fills only the gaps.
	expectedIssuer := issuer
	jwksURL := identityEnv("IDENTITY_JWKS_URL")
	tokenURL = identityEnv("IDENTITY_TOKEN_URL")
	if !hasConfiguredValue(jwksURL) || !hasConfiguredValue(tokenURL) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		discovered, err := oidc.Discover(ctx, issuer, nil)
		if err != nil {
			return nil, "", "", "", fmt.Errorf("discover %s provider metadata: %w", provider, err)
		}
		expectedIssuer = discovered.Issuer
		if !hasConfiguredValue(jwksURL) {
			jwksURL = discovered.JWKSURI
		}
		if !hasConfiguredValue(tokenURL) {
			tokenURL = discovered.TokenEndpoint
		}
	}

	cfg := oidc.Config{
		ProviderName: provider,
		Issuer:       expectedIssuer,
		JWKSURL:      jwksURL,
		Audience:     identityEnv("IDENTITY_AUDIENCE"),
		OrgClaim:     identityEnvOrDefault("IDENTITY_ORG_CLAIM", "organization_id"),
		// The claim a person's groups are read from at sign-in, to feed the
		// teams an organisation mapped to them (IDENTITY_GROUP_CLAIM, which
		// the header-jwt mode reads for its group gate).
		GroupsClaim:   identityEnvOrDefault("IDENTITY_GROUP_CLAIM", oidc.DefaultGroupsClaim),
		ClientIDClaim: identityEnv("IDENTITY_CLIENT_ID_CLAIM"),
		ClientID:      clientID,
		// Providers that return the verified profile in the token response
		// rather than in the signed token declare it here.
		AllowMissingEmail: identityEnv("IDENTITY_EMAIL_FROM_TOKEN_RESPONSE") == "true",
	}
	if claim := identityEnv("IDENTITY_EMAIL_CLAIM"); claim != "" {
		cfg.EmailClaim = claim
	}

	// Standard OIDC binds an id_token to its relying party through `aud` ==
	// client id. A minimally-configured provider supplies neither an explicit
	// IDENTITY_AUDIENCE nor a non-standard IDENTITY_CLIENT_ID_CLAIM, so default
	// the audience binding to the client id: without it oidc.New fails closed
	// ("an audience binding is required"), and demanding the non-standard
	// client_id claim rejects id_tokens (e.g. WorkOS AuthKit) that never carry it.
	// Only the generic id_token path opts in — WorkOS validates an access token
	// whose aud is not the client id, so it keeps requiring an explicit binding.
	if defaultAudienceToClientID && !hasConfiguredValue(cfg.Audience) && !hasConfiguredValue(cfg.ClientIDClaim) {
		cfg.Audience = clientID
	}

	v, err := oidc.New(cfg)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("initialize %s validator: %w", provider, err)
	}

	if strings.TrimSpace(tokenURL) == "" {
		return nil, "", "", "", fmt.Errorf(
			"identity provider %s published no token endpoint; set IDENTITY_TOKEN_URL", provider)
	}
	return v, tokenURL, clientID, clientSecret, nil
}

// configuredProviderSignOut resolves what the identity provider offers for
// ending its own session. The endpoint comes from an explicit
// IDENTITY_END_SESSION_URL pin, or from the provider's discovery document when
// the deployment configured an issuer — the same two sources, in the same
// order, as the JWKS and token endpoints.
//
// A discovery failure here is a warning and not a boot refusal, deliberately:
// by the time this runs the login path has already discovered the same document
// successfully (buildProviderStack would have failed the boot otherwise), so a
// failure is transient, and refusing to start a host whose sign-in works because
// its sign-out could not be enriched trades a working deployment for a
// cosmetic one. The consequence is stated at boot instead: no end-session URL
// is returned, and a sign-out ends the host session only.
//
// A provider configured from a preset rather than from an issuer (auth0,
// google) reaches this with no IDENTITY_ISSUER and needs the explicit pin;
// Google publishes no end_session_endpoint at all.
func configuredProviderSignOut(ctx context.Context, provider string) business.ProviderSignOut {
	signOut := business.ProviderSignOut{
		ClientID:              identityEnv("IDENTITY_CLIENT_ID"),
		PostLogoutRedirectURI: identityEnv("IDENTITY_POST_LOGOUT_REDIRECT_URI"),
	}
	if pinned := identityEnv("IDENTITY_END_SESSION_URL"); hasConfiguredValue(pinned) {
		signOut.EndSessionEndpoint = pinned
		return signOut
	}
	issuer := identityEnv("IDENTITY_ISSUER")
	if !hasConfiguredValue(issuer) {
		return signOut
	}
	discoverCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	discovered, err := oidc.Discover(discoverCtx, issuer, nil)
	if err != nil {
		wool.Get(ctx).In("configuredProviderSignOut").Warn(
			"could not read the provider's end_session_endpoint; a sign-out ends the host session only",
			wool.Field("provider", provider), wool.ErrField(err))
		return signOut
	}
	signOut.EndSessionEndpoint = discovered.EndSessionEndpoint
	return signOut
}

func identityEnvOrDefault(key, fallback string) string {
	if value := identityEnv(key); hasConfiguredValue(value) {
		return value
	}
	return fallback
}

func buildProviderStack(provider, selectedFixture string) (auth.TokenValidator, business.CodeExchanger, error) {
	switch provider {
	case "dev":
		if selectedFixture == "" {
			return nil, nil, fmt.Errorf("development authentication requires an explicit Codefly SDK-selected fixture")
		}
		fixturePath, err := fixtures.FixturePath(selectedFixture)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve development fixture: %w", err)
		}
		v, err := devvalidator.New(fixturePath)
		if err != nil {
			return nil, nil, fmt.Errorf("initialize development fixture validator: %w", err)
		}
		return v, nil, nil

	case "workos":
		return buildDiscoveredOIDCStack(provider)

	case "oidc":
		return buildGenericOIDCStack(provider)

	case "auth0":
		domain := identityEnv("IDENTITY_DOMAIN")
		audience := identityEnv("IDENTITY_AUDIENCE")
		clientID := identityEnv("IDENTITY_CLIENT_ID")
		clientSecret := identityProviderSecret("IDENTITY_CLIENT_SECRET")
		if !hasConfiguredValue(domain) || !hasConfiguredValue(clientID) || !hasConfiguredValue(clientSecret) || !hasConfiguredValue(audience) {
			return nil, nil, fmt.Errorf("identity provider auth0 requires IDENTITY_DOMAIN, IDENTITY_AUDIENCE, IDENTITY_CLIENT_ID, and IDENTITY_CLIENT_SECRET")
		}
		v, err := oidc.New(oidc.Auth0Config(domain, audience))
		if err != nil {
			return nil, nil, fmt.Errorf("initialize Auth0 validator: %w", err)
		}
		ex, err := oidc.NewExchanger(oidc.ExchangerConfig{
			TokenURL:     fmt.Sprintf("https://%s/oauth/token", domain),
			ClientID:     clientID,
			ClientSecret: clientSecret,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("initialize Auth0 exchanger: %w", err)
		}
		return v, oidc.AsBusinessExchanger(ex), nil

	case "google":
		clientID := identityEnv("IDENTITY_CLIENT_ID")
		clientSecret := identityProviderSecret("IDENTITY_CLIENT_SECRET")
		if !hasConfiguredValue(clientID) || !hasConfiguredValue(clientSecret) {
			return nil, nil, fmt.Errorf("identity provider google requires IDENTITY_CLIENT_ID and IDENTITY_CLIENT_SECRET")
		}
		v, err := oidc.New(oidc.GoogleConfig(clientID))
		if err != nil {
			return nil, nil, fmt.Errorf("initialize Google validator: %w", err)
		}
		ex, err := oidc.NewExchanger(oidc.ExchangerConfig{
			TokenURL:     "https://oauth2.googleapis.com/token",
			ClientID:     clientID,
			ClientSecret: clientSecret,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("initialize Google exchanger: %w", err)
		}
		return v, oidc.AsBusinessExchanger(ex), nil

	case "header-jwt":
		v, err := buildHeaderJWTValidator()
		if err != nil {
			return nil, nil, err
		}
		return v, nil, nil

	case "fixture":
		return nil, nil, fmt.Errorf("identity provider fixture requires an explicit Codefly fixture")
	case "":
		return nil, nil, fmt.Errorf("IDENTITY_PROVIDER is required in the Codefly identity workspace configuration")
	default:
		// A non-preset name is a generic OpenID Connect provider only when the
		// operator explicitly declares it one. Without that opt-in an unrecognized
		// value fails startup closed — so a typo of a preset (e.g. "wrokos") is
		// rejected here instead of silently building a generic stack that would
		// mismatch the intended provider's token shape and fail at first login.
		if identityEnv("IDENTITY_GENERIC_OIDC") != "true" {
			return nil, nil, fmt.Errorf(
				"unsupported identity provider %q; set IDENTITY_GENERIC_OIDC=true to configure it as a generic OpenID Connect provider", provider)
		}
		return buildGenericOIDCStack(provider)
	}
}

// buildHeaderJWTValidator configures the gateway-pre-authenticated validator
// from the Codefly identity configuration. Audience is mandatory; JWKS is
// mandatory unless the operator has deliberately opted into perimeter-trust
// decode via IDENTITY_PERIMETER_TRUST_DECODE.
func buildHeaderJWTValidator() (auth.TokenValidator, error) {
	trustDecode := identityEnv("IDENTITY_PERIMETER_TRUST_DECODE") == "true"
	if err := refusePerimeterTrustDecodeInCluster(trustDecode, infra.InCluster()); err != nil {
		return nil, err
	}
	v, err := headerjwt.New(headerjwt.Config{
		ProviderName:         identityEnvOrDefault("IDENTITY_PROVIDER_NAME", "header-jwt"),
		JWKSURL:              identityEnv("IDENTITY_JWKS_URL"),
		Audience:             identityEnv("IDENTITY_AUDIENCE"),
		Issuer:               identityEnv("IDENTITY_ISSUER"),
		SubjectClaim:         identityEnv("IDENTITY_SUBJECT_CLAIM"),
		EmailClaim:           identityEnv("IDENTITY_EMAIL_CLAIM"),
		EmailVerifiedClaim:   identityEnv("IDENTITY_EMAIL_VERIFIED_CLAIM"),
		NameClaims:           identityEnvList("IDENTITY_NAME_CLAIMS"),
		GroupClaim:           identityEnv("IDENTITY_GROUP_CLAIM"),
		AllowedGroups:        identityEnvList("IDENTITY_ALLOWED_GROUPS"),
		PerimeterTrustDecode: trustDecode,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize header-jwt validator: %w", err)
	}
	return v, nil
}

// identityEnvList reads a comma-separated identity configuration value into a
// trimmed, non-empty slice.
func identityEnvList(key string) []string {
	raw := identityEnv(key)
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// emailConfiguration is what the email group resolves to: the sender address
// and the provider, or a nil sender when the deployment sends no email.
type emailConfiguration struct {
	from   string
	sender email.Sender
}

// emailEnv is Codefly-only, like identityEnv: the provider, the sender address
// and the provider's secrets all come from the `email` workspace configuration
// group. A raw process variable is not a second authority — reading
// EMAIL_PROVIDER from the process environment is what let a deployed cell that
// configured the group fall back to the log sink without a word.
func emailEnv(key string) string {
	value, _ := codefly.For(codefly.Context()).WorkspaceValue("email", key)
	return strings.TrimSpace(value)
}

// configuredEmail makes provider selection explicit and refuses every
// configuration that would silently not deliver. Outside the local environment
// an unset provider and the log sink are both refused: the log sink reports
// success, prints each message — accept tokens included — to the service log,
// and leaves invitations "queued" forever. A deployment that really sends no
// email says so with EMAIL_PROVIDER=disabled. Each factory validates its own
// secrets and fails closed; adding a provider is one Register call.
func configuredEmail(ctx context.Context, isLocal bool) (emailConfiguration, error) {
	if applicationEnv("EMAIL_FROM") != "" {
		return emailConfiguration{}, fmt.Errorf("email: EMAIL_FROM is set in the application configuration group; it belongs to the email group")
	}
	provider := strings.ToLower(emailEnv("EMAIL_PROVIDER"))
	switch {
	case provider == "" && isLocal:
		provider = "log"
	case provider == "":
		return emailConfiguration{}, fmt.Errorf("email: EMAIL_PROVIDER is required outside the local environment (resend, or disabled to run without email)")
	case provider == "log" && !isLocal:
		return emailConfiguration{}, fmt.Errorf("email: EMAIL_PROVIDER=log only prints messages and is refused outside the local environment (use resend, or disabled to run without email)")
	}
	from := emailEnv("EMAIL_FROM")
	if from == "" {
		if provider == "resend" && !isLocal {
			return emailConfiguration{}, fmt.Errorf("email: EMAIL_FROM is required when EMAIL_PROVIDER=resend outside the local environment")
		}
		from = "no-reply@localhost"
	}

	registry := email.NewRegistry()
	registry.Register("disabled", disabledEmailFactory)
	registry.Register("log", logEmailFactory)
	registry.Register("resend", resendEmailFactory)
	sender, err := registry.Select(ctx, provider)
	if err != nil {
		return emailConfiguration{}, err
	}
	return emailConfiguration{from: from, sender: sender}, nil
}

func resendCredentialsPresent() bool {
	return emailEnv("RESEND_API_KEY") != "" || emailEnv("RESEND_WEBHOOK_SECRET") != ""
}

// disabledEmailFactory selects no sender. It is a registered provider rather
// than an absence so that "this deployment sends no email" is a decision
// someone wrote down, not a default nobody noticed.
func disabledEmailFactory(context.Context) (email.Sender, error) {
	if resendCredentialsPresent() {
		return nil, fmt.Errorf("email: Resend credentials are present while EMAIL_PROVIDER is disabled")
	}
	return nil, nil
}

func logEmailFactory(ctx context.Context) (email.Sender, error) {
	if resendCredentialsPresent() {
		return nil, fmt.Errorf("email: Resend credentials are present while EMAIL_PROVIDER is log")
	}
	w := wool.Get(ctx).In("pickEmailSender")
	return email.NewLogSender(func(format string, args ...any) {
		w.Info(fmt.Sprintf(format, args...))
	}), nil
}

func resendEmailFactory(_ context.Context) (email.Sender, error) {
	key := emailEnv("RESEND_API_KEY")
	webhookSecret := emailEnv("RESEND_WEBHOOK_SECRET")
	if key == "" || webhookSecret == "" {
		return nil, fmt.Errorf("email: RESEND_API_KEY and RESEND_WEBHOOK_SECRET are required when EMAIL_PROVIDER=resend")
	}
	return email.NewResendSender(email.ResendConfig{
		APIKey:        key,
		BaseURL:       emailEnv("RESEND_API_BASE"),
		WebhookSecret: webhookSecret,
	})
}

// previousSigningKeys returns any rotated-out signing keys the minter should
// still accept for verification, so access tokens signed by them keep verifying
// during an overlapping rotation window. JWT_PREVIOUS_PUBLIC_KEYS is a
// comma-separated list of base64 Ed25519 public keys; empty (the steady state)
// yields none. A malformed entry is logged and skipped rather than failing
// startup.
func previousSigningKeys(ctx context.Context) []ed25519core.PublicKey {
	var keys []ed25519core.PublicKey
	for _, encoded := range strings.Split(workspaceEnv("internal-auth", "JWT_PREVIOUS_PUBLIC_KEYS"), ",") {
		encoded = strings.TrimSpace(encoded)
		if encoded == "" {
			continue
		}
		pub, err := decodeEd25519PublicKey(encoded)
		if err != nil {
			wool.Get(ctx).In("previousSigningKeys").Warn("ignoring malformed previous signing key", wool.ErrField(err))
			continue
		}
		keys = append(keys, pub)
	}
	return keys
}

// decodeEd25519PublicKey accepts a standard or raw-url base64 Ed25519 public
// key. Operators paste keys in either form; both decode to the same 32 bytes.
func decodeEd25519PublicKey(encoded string) (ed25519core.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
	}
	if len(raw) != ed25519core.PublicKeySize {
		return nil, fmt.Errorf("wrong public key size: got %d want %d", len(raw), ed25519core.PublicKeySize)
	}
	return ed25519core.PublicKey(raw), nil
}

// devFixtureAuthProvider reports whether authProvider is one of the local
// fixture-backed modes. Only these may fall back to an ephemeral signing key;
// with any real identity provider the key must load from Vault.
func devFixtureAuthProvider(authProvider string) bool {
	return authProvider == "fixture" || authProvider == "dev"
}

// refusePerimeterTrustDecodeInCluster refuses to start a header-jwt sign-in
// that skips the signature check (IDENTITY_PERIMETER_TRUST_DECODE=true) when
// this process runs in a Kubernetes pod. Decode-only reads what a token says
// without checking who signed it, so anyone who reaches the login route can
// write one. The refusal keys on the in-cluster fact (the kubelet's service
// host and projected credential), which no configuration sets or clears, never
// on the environment's name.
func refusePerimeterTrustDecodeInCluster(trustDecode, inCluster bool) error {
	if trustDecode && inCluster {
		return fmt.Errorf("IDENTITY_PERIMETER_TRUST_DECODE=true disables the signature check of the header-jwt sign-in, and this process runs in a Kubernetes cluster: a deployed sign-in verifies every token against IDENTITY_JWKS_URL, so it does not start — remove the key from this environment's identity configuration")
	}
	return nil
}

// requireLocalForDevFixtureProvider refuses to start with the dev or fixture
// identity provider outside the local environment. Those providers accept
// unauthenticated identities by design; selecting one in a deployed environment
// (via IDENTITY_PROVIDER=dev/fixture) would turn the whole authentication
// boundary off, so it fails closed at startup instead.
func requireLocalForDevFixtureProvider(authProvider string, isLocal bool) error {
	if devFixtureAuthProvider(authProvider) && !isLocal {
		return fmt.Errorf("identity provider %q is only permitted in the local environment", authProvider)
	}
	return nil
}

// loadSigningKey returns the host's Ed25519 access-token signing key, from
// whichever backend the `key-service` group selected for it.
//
// The key must persist across restarts and be identical across replicas: it
// signs JWTs, seeds the OAuth-state signer, and is the public key the gateway's
// ext_authz check and permissions plugin pin. A deployed environment refuses to
// boot if the load fails — an ephemeral key would make each replica sign
// differently, break existing sessions, and desynchronise the pinned key. This
// fails closed rather than fail-open-to-broken.
//
// On the `vault` backend the key's custody is the cell's, never accounts': the
// platform's identity-seeding command writes the keypair to Vault once,
// create-only, from the cell's durable seed, so a re-seed restores the *same*
// keypair and the `kid` the gateway pinned does not move
// (module/KEY_ROTATION.md, "Custody of the signing key"). accounts therefore
// never generates one outside the local environment: a self-minted key would
// silently diverge from that seed, invalidating every live session and leaving
// two cells signing differently.
//
// The refusal quotes VAULT_KEY_CUSTODY from the `vault` configuration group
// when the cell sets it, so the operator reading a crash loop sees their own
// seeding command rather than a sentence about one. This module never names
// that command itself: a module names nothing above it.
//
// The `kms` backend cannot hold this key at all, and keyservice.Selection
// refuses it there by name: its material never leaves the service, while the
// Work Context signer, the delegation minter and the OAuth state signer are each
// handed the key itself. So there is no custody command to name on that backend
// because the backend is not reachable for this key — see ReadVaultSigningKey.
//
// allowEphemeral is set only in dev/fixture mode, where a freshly generated key
// lets `codefly run service frontend --fixture dev-admin` work on a machine with
// no Vault. The fallback logs a warning. isLocal is checked here as well as at
// the provider gate: the two conditions are enforced in different functions, and
// an argument that spans two functions is one a later edit can quietly break.
func loadSigningKey(
	ctx context.Context,
	keys *keyservice.Binding,
	allowEphemeral, isLocal bool,
) (ed25519core.PrivateKey, error) {
	ephemeral := allowEphemeral && isLocal
	key, err := keys.SigningKey(ctx, ephemeral)
	switch {
	case err == nil:
		return key, nil
	case errors.Is(err, keyservice.ErrNoSigningKey):
		// The cause travels with the sentinel, so a local developer whose Vault
		// is misconfigured is told WHY it did not answer rather than being left
		// to guess from "no signing key is bound".
		wool.Get(ctx).In("loadSigningKey").Warn(
			"could not load the signing key — falling back to ephemeral", wool.ErrField(err))
		return keyservice.GenerateSigningKey()
	case keys.SigningBackend == keyservice.BackendVault:
		return nil, fmt.Errorf("%w — seed it from the cell's durable identity seed%s; accounts never mints its own outside the local environment", err, keyCustodyHint())
	default:
		return nil, err
	}
}

// requireStartupConfiguration refuses to start on configuration that cannot
// work, before the process acquires anything. It is the one place a boot-time
// configuration requirement is registered, so each is enforced at a moment a
// deployment can still be fixed rather than discovered from a crash loop — and
// so a test can reach all of them with nothing running.
func requireStartupConfiguration(ctx context.Context, isLocal bool) error {
	// First, so a deployed composition that sets the allowance is told so before
	// any other refusal can answer in its place.
	if err := configureLocalEgress(isLocal, infra.InCluster()); err != nil {
		return err
	}
	if err := configureMeshEgress(codefly.For(ctx)); err != nil {
		return err
	}
	selection, err := keyservice.Selection(ctx, isLocal)
	if err != nil {
		return err
	}
	// Before requireKeyCustody, so an absent GROUP is reported as itself rather
	// than as the first key read out of it.
	if err := requireVaultGroup(selection, isLocal); err != nil {
		return err
	}
	if err := requireKeyCustody(selection.SigningBackend, isLocal); err != nil {
		return err
	}
	if err := requirePerimeterCredentials(isLocal); err != nil {
		return err
	}
	return requireApplicationBaseURL(isLocal)
}

// configureLocalEgress installs the callable-source local egress allowance
// (`datasource-oauth/local_egress`, apisource/local_egress.go), or refuses to
// start when it is set on a runtime that is not local.
//
// "Local" here is two facts the host already has, and both must hold:
//
//   - the Codefly environment is local (codefly.IsLocal) — the one environment
//     identity every other local-only exemption in this file reads;
//   - the process is not in a Kubernetes pod (infra.InCluster) — the kubelet's
//     own projection, which the solution host already treats as its in-cluster
//     identity.
//
// The environment alone is one variable, delivered by whatever renders the
// deployment, so a deployment could name itself local. The pod fact is put
// there by the kubelet, and no configuration value can set or clear it. A
// Codefly-rendered pod mounts no service-account token by default, so there the
// fact is KUBERNETES_SERVICE_HOST alone: defeating both checks takes the pod
// spec — CODEFLY__ENVIRONMENT=local and an explicit override clearing that
// variable — never a configuration value. A deployment that can name itself
// local has already lifted the refusals of the dev identity provider and the
// ephemeral signing key, both worse than this allowance. A local runtime started by
// `codefly run` has neither fact, so the allowance works exactly where it is
// meant to: on a developer's machine. A local Kubernetes cluster is refused
// too, by the same rule; it is not where a stub provider runs "beside" the host.
//
// Even past both checks the allowance admits only explicit loopback ip:port
// entries, so it never reaches beyond the host's own network namespace. In a
// pod that namespace is shared with every container in the pod, sidecars
// included (a mesh proxy's admin port is on loopback); on a developer's machine
// it is every local listener, chosen by the developer who lists the port.
func configureLocalEgress(isLocal, inCluster bool) error {
	value := workspaceEnv("datasource-oauth", "local_egress")
	err := apisource.ConfigureLocalEgress(value, isLocal && !inCluster)
	switch {
	case err == nil:
		if strings.TrimSpace(value) != "" {
			wool.Get(context.Background()).In("configureLocalEgress").Warn(
				"callable sources may dial these loopback addresses past the public-address guard (local runtime only)",
				wool.Field("datasource-oauth/local_egress", value))
		}
		return nil
	case errors.Is(err, apisource.ErrLocalEgressOutsideLocal):
		return fmt.Errorf("datasource-oauth/local_egress is set, but this runtime is not local (local environment: %t, in a Kubernetes pod: %t): "+
			"remove it from this composition. The allowance exists only so a host booted on a developer's machine can reach a stub provider beside it; "+
			"a deployed host reaches public addresses only: %w", isLocal, inCluster, err)
	default:
		return fmt.Errorf("datasource-oauth/local_egress: %w", err)
	}
}

// configureMeshEgress installs the mesh egress admission every guarded egress
// path applies, or refuses to start on one it cannot install.
//
// On a cell whose ambient mesh resolves each declared egress host to an
// address it allocated (240.240.0.0/16 by default), those addresses are not
// public, so without this every guarded path refuses the hosts the cell exists
// to reach. Three values:
//
//   - internal-transport/mesh-protected, the mesh assertion the group already
//     carries. Without it nothing is admitted: declared hosts are inert, and a
//     mesh egress range refuses startup;
//   - egress/HOSTS: the hosts the environment's egress declaration gives this
//     service, as `host:port`, which Codefly generates and delivers;
//   - internal-transport/mesh-egress-range: the CIDR prefixes the mesh
//     allocates from, inside 240.0.0.0/4 or 2001:2::/48; 240.240.0.0/16 when
//     empty.
func configureMeshEgress(source meshtransport.Source) error {
	meshed, err := meshtransport.Protected(source)
	if err != nil {
		return err
	}
	// Literal groups and keys, so the configuration-dependency gate sees the reads.
	hosts, _ := source.WorkspaceValue("egress", "HOSTS")
	ranges, _ := source.WorkspaceValue("internal-transport", "mesh-egress-range")
	if err := auth.ConfigureMeshEgress(meshed, hosts, ranges); err != nil {
		return fmt.Errorf("egress/HOSTS, internal-transport/mesh-egress-range: %w", err)
	}
	if meshed && strings.TrimSpace(hosts) != "" {
		wool.Get(context.Background()).In("configureMeshEgress").Info(
			"guarded egress admits these declared hosts at the mesh's egress addresses",
			wool.Field("egress/HOSTS", hosts),
			wool.Field("internal-transport/mesh-egress-range", ranges))
	}
	return nil
}

// requireApplicationBaseURL refuses to start a deployed runtime without the
// origin it treats as its own.
//
// It is the value that binds an OAuth redirect, an authenticator's relying party
// and every emailed link. Unset, each of those was bound to whatever origin the
// request's trusted hop forwarded — which that hop derived from the caller's own
// forwarding header — so a caller chose the host a sign-in returned to and the host
// an emailed link pointed at. A cell without it is a cell whose verified origin is
// a request parameter, so it refuses here, where a deployment can still be fixed,
// rather than serving a sign-in bound to somewhere else.
// usableDatasourceKey resolves one datasource message-authentication key, or nil
// when a deployed runtime may not use what is configured.
//
// The shipped local defaults for this group carry placeholder markers, exactly as
// every other secret group's do, and this module's repository is public. A deployed
// runtime holding one would be signing with a published value, so it is treated as
// ABSENT rather than refused at boot: unlike a perimeter credential, a datasource
// key is not required for the service to serve, and the purpose it signs for
// already has a defined unavailable state. Refusing to start would turn an
// unprovisioned optional purpose into an outage.
//
// Local development uses the shipped default, which is its intended value.
func usableDatasourceKey(key string, isLocal bool) []byte {
	value := strings.TrimSpace(workspaceEnv("datasource-keys", key))
	if value == "" {
		return nil
	}
	if isLocal {
		return []byte(value)
	}
	if looksLikeShippedPlaceholder(value) {
		wool.Get(context.Background()).In("usableDatasourceKey").Warn(
			"a datasource key carries a placeholder this module ships in its public local defaults; "+
				"the purpose it signs for is unavailable until the key is provisioned for this cell",
			wool.Field("key", "datasource-keys/"+key))
		return nil
	}
	if len(value) < minimumPerimeterCredentialLength {
		wool.Get(context.Background()).In("usableDatasourceKey").Warn(
			"a datasource key is shorter than the minimum for a signing key; "+
				"the purpose it signs for is unavailable until it is replaced",
			wool.Field("key", "datasource-keys/"+key),
			wool.Field("minimum", minimumPerimeterCredentialLength))
		return nil
	}
	return []byte(value)
}

func requireApplicationBaseURL(isLocal bool) error {
	if isLocal {
		return nil
	}
	configured, err := configuredApplicationBaseURL()
	if err != nil {
		return err
	}
	if configured == "" {
		return fmt.Errorf("application: APP_BASE_URL is required outside the local environment: " +
			"set it in the `application` configuration group to this cell's public origin, which is " +
			"what binds an OAuth redirect, the authenticator relying-party origin and every emailed link")
	}
	return nil
}

// requireVaultGroup refuses to start when the key service this deployment
// selected is REACHED THROUGH the `vault` configuration group and that group
// carries nothing.
//
// WHY IT IS A REFUSAL OF ITS OWN, AND FIRST. Whether the group is declared at
// all is a fact about the composition rather than a missing value: the module
// agent declares it while a Vault is selected and withdraws it with the
// selection (gitops.go, regenerateServiceManifests), so when it is gone every
// key in it reads empty at once. Without this check the first key anything
// happens to read answers for the whole group — VAULT_KEY_CUSTODY below, whose
// refusal tells an operator to put a seeding command into a group that is not
// there — and the deployment is sent to fix the wrong thing. On the cloud key
// service the same emptiness is correct, and its reason is the selection:
// `vault group not declared: key service backend is kms`.
//
// Both families are asked, because either one selecting Vault needs the
// binding: KEY_SERVICE_BACKEND=vault seals stored credentials through Transit,
// and KEY_SERVICE_SIGNING_BACKEND=vault reads the signing key from KV.
//
// The tell is the group's own non-secret keys, not VAULT_ADDR alone:
// VAULT_AUTH_METHOD has a shipped default (`token`), so a delivered group is
// never entirely empty, while a withdrawn one has no key at all. A group that
// is declared and carries nothing is the same refusal for the same reason,
// which is why the message says "carries no values" rather than asserting
// which of the two happened.
func requireVaultGroup(selection keyservice.Selected, isLocal bool) error {
	if isLocal {
		return nil
	}
	if selection.Backend != keyservice.BackendVault && selection.SigningBackend != keyservice.BackendVault {
		return nil
	}
	if strings.TrimSpace(workspaceEnv("vault", "VAULT_AUTH_METHOD")) != "" ||
		strings.TrimSpace(workspaceEnv("vault", "VAULT_ADDR")) != "" {
		return nil
	}
	return fmt.Errorf("vault: the `vault` configuration group carries no values, but the key service backend is %s/%s=vault: VAULT_ADDR, VAULT_AUTH_METHOD, VAULT_APPROLE_MOUNT and the AppRole credential in its secret half are how that backend is reached, and a composition declares the group only while a Vault is selected — so either select %s=kms with %s=kms-wrapped in the `key-service` configuration group, or compose the `vault` service in this composition's module.codefly.yaml `services:` (declaring it a managed service of kind cell-vault when the cell runs its own Vault) so the group is delivered with it",
		keyservice.BackendKey, keyservice.SigningBackendKey, keyservice.BackendKey, keyservice.SigningBackendKey)
}

// requireKeyCustody refuses to start outside the local environment without the
// cell's seeding command.
//
// It is required rather than optional because of how the October 2026 incident
// actually went: an operator met `load signing key from Vault: vault http 404`,
// nothing on the failure path said where the key was supposed to come from, and
// they generated a fresh keypair by hand — which invalidated every live session
// and left the durable seed and Vault disagreeing. A diagnostic that is present
// only when somebody remembered to configure it is absent exactly when the
// incident happens, so the configuration is checked at boot, when a deployment
// can still be fixed, rather than discovered during one.
//
// This module cannot name the command itself: it names nothing above it, and
// the verb belongs to the cell. So the composition supplies it and this only
// insists that it did.
func requireKeyCustody(signingBackend keyservice.Backend, isLocal bool) error {
	// Only the `vault` backend has a seeding command to name. A Cloud KMS key
	// version is provisioned as cloud resources and read by name, so there is
	// no key for an operator to write and nothing for this diagnostic to quote;
	// insisting on it there would be a configuration requirement that cannot be
	// satisfied.
	if isLocal || signingBackend != keyservice.BackendVault {
		return nil
	}
	if strings.TrimSpace(workspaceEnv("vault", "VAULT_KEY_CUSTODY")) != "" {
		return nil
	}
	return fmt.Errorf("vault: VAULT_KEY_CUSTODY is required outside the local environment: set it in the `vault` configuration group to the command this cell uses to seed secret/data/jwt-signing-key, so an operator meeting a missing-key refusal is told what to run rather than left to mint a key by hand (module/KEY_ROTATION.md, \"Custody of the signing key\")")
}

// keyCustodyHint renders the cell's own seeding command into the refusal, from
// VAULT_KEY_CUSTODY in the `vault` configuration group. It is a free-text
// operator note, so it is bounded and stripped of newlines before it reaches a
// log line: an unbounded value from configuration would otherwise let whoever
// writes the group forge log entries around the refusal.
//
// The empty branch is reachable only in the local environment, where
// requireKeyCustody does not insist on the key: a local run has no cell and no
// seeding command.
func keyCustodyHint() string {
	custody := strings.TrimSpace(workspaceEnv("vault", "VAULT_KEY_CUSTODY"))
	if custody == "" {
		return " (module/KEY_ROTATION.md, \"Custody of the signing key\"; the cell's runbook names the command, and VAULT_KEY_CUSTODY in the `vault` configuration group puts it in this message)"
	}
	custody = strings.Join(strings.Fields(custody), " ")
	if len(custody) > 200 {
		custody = custody[:200] + "…"
	}
	return " — " + custody
}

// billingNotifier converts a completed billing projection into channel-specific
// delivery commands.
type billingNotifier struct {
	outbox        *email.Outbox
	notifications *business.Service
	billingURL    string
}

func (n *billingNotifier) EnqueueBillingEmail(ctx context.Context, message billing.BillingEmail) error {
	if n == nil || n.outbox == nil {
		return fmt.Errorf("billing: email notifier is not configured")
	}
	variables := make(map[string]string, len(message.Variables)+1)
	for key, value := range message.Variables {
		variables[key] = value
	}
	variables["billing_url"] = n.billingURL
	return n.outbox.EnqueueTemplate(ctx, email.TemplateRequest{
		DeliveryKey: message.DeliveryKey,
		Scope:       email.TenantScope(message.OrganizationID),
		Source:      "saas.billing",
		Template:    message.Template,
		To:          message.To,
		Variables:   variables,
	})
}

func (n *billingNotifier) CreateBillingNotification(
	ctx context.Context,
	message billing.BillingNotification,
) error {
	if n == nil || n.notifications == nil {
		return fmt.Errorf("billing: in-app notifier is not configured")
	}
	_, err := n.notifications.CreateNotification(ctx, business.CreateNotificationInput{
		UserID:         message.RecipientID,
		OrgID:          message.OrganizationID,
		Title:          message.Title,
		Body:           message.Body,
		Type:           "billing",
		ActionURL:      message.ActionURL,
		Category:       business.NotificationCategoryBilling,
		IdempotencyKey: message.DeliveryKey,
	})
	return err
}

// registerMembershipCacheHealth makes a store-only membership cache visible
// beyond the boot log: a degraded `membership-cache` component on /v1/status
// (still 200 — the replica serves, from the store) and the
// saas.accounts.membership_cache.store_only gauge (1 while store-only).
func registerMembershipCacheHealth(c *membership.Cache) {
	adapters.RegisterStatusProbe(adapters.StatusProbe{
		Name:  "membership-cache",
		Check: func(context.Context) error { return c.StoreOnly() },
	})
	gauge, err := otel.Meter("github.com/codefly-dev/module-platform-host/accounts").Int64ObservableGauge(
		"saas.accounts.membership_cache.store_only",
		otelmetric.WithDescription("1 while org membership reads bypass the cache and go to the store because Redis was unreachable at boot."),
	)
	if err != nil {
		return
	}
	_, _ = otel.Meter("github.com/codefly-dev/module-platform-host/accounts").RegisterCallback(
		func(_ context.Context, o otelmetric.Observer) error {
			var storeOnly int64
			if c.StoreOnly() != nil {
				storeOnly = 1
			}
			o.ObserveInt64(gauge, storeOnly)
			return nil
		}, gauge)
}

// dialObjectStorage opens the connection to the composed object-storage
// service. Codefly resolves its endpoint; the service's agent hands its per-run
// token to consumers as the "token" secret of its object-storage configuration.
// A deployed cell publishes no such token — it runs the service anonymous and
// gates callers at the mesh — so an absent token dials without one. A
// composition that leaves the service out has no endpoint for it: the host
// then runs without object storage, and an object-storage sync refuses by name.
func dialObjectStorage(ctx context.Context) (*grpc.ClientConn, error) {
	network := codefly.For(ctx).Service("object-storage").Endpoint("grpc").API("grpc").NetworkInstance()
	if network == nil || network.Address == "" {
		wool.Get(ctx).Info("no object-storage service is composed; object-storage datasources cannot sync")
		return nil, nil
	}
	token, _ := codefly.For(ctx).Service("object-storage").Secret("object-storage", "token")
	target, transport, err := host.Endpoint(ctx, network.Address)
	if err != nil {
		return nil, fmt.Errorf("object-storage transport: %w", err)
	}
	conn, err := objectstore.Dial(target, transport, token)
	if err != nil {
		return nil, fmt.Errorf("dial object-storage: %w", err)
	}
	return conn, nil
}
