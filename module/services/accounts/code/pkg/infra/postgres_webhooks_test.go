//go:build !pure

package infra_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	codefly "github.com/codefly-dev/sdk-go"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/codefly-dev/core/sdk"
	"github.com/codefly-dev/core/wool"

	"accounts/pkg/billing"
	pgbilling "accounts/pkg/billing/pg"
	"accounts/pkg/business"
	jobsv1 "accounts/pkg/gen/saas/jobs/v1"
	webhooksv1 "accounts/pkg/gen/saas/webhooks/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
	"accounts/pkg/jobs"

	"google.golang.org/protobuf/proto"

	"accounts/internal/testdb"
)

type webhookProjectionCipher struct{}

type rejectingWebhookJobProducer struct{}

func (rejectingWebhookJobProducer) EnqueueJob(
	context.Context,
	*jobsv1.EnqueueJobRequest,
) (*jobsv1.EnqueueJobResponse, error) {
	return nil, errors.New("reject generated webhook job")
}

func (webhookProjectionCipher) EncryptSecret(_ context.Context, _, plaintext string) (string, error) {
	return plaintext, nil
}

func (webhookProjectionCipher) DecryptSecret(_ context.Context, _, envelope string) (string, error) {
	return envelope, nil
}

// Shared test fixtures — initialized once in TestMain.
var (
	testStore *infra.PostgresStore
	testPool  *pgxpool.Pool
	testCtx   context.Context
)

func TestMain(m *testing.M) {
	exitCode, err := testdb.RunWithPackageLock(func() int {
		return runPostgresInfraTests(m)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "integration test lifecycle lock: %v\n", err)
		os.Exit(1)
	}
	os.Exit(exitCode)
}

func runPostgresInfraTests(m *testing.M) int {
	if raw := os.Getenv("ACCOUNTS_INSTALLER_TEST_DATABASE_URL"); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "localhost") || !strings.HasPrefix(parsed.Path, "/installer_test_") {
			fmt.Fprintln(os.Stderr, "installer tests require a disposable loopback installer_test_ database")
			return 1
		}
		store, err := infra.NewPostgresStoreFromURL(context.Background(), raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer store.Close()
		// A test-only raw pool on the same login, for the raw SQL the suite
		// runs as the request login; the store itself exposes no pool.
		pool, err := pgxpool.New(context.Background(), raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pool.Close()
		testStore, testPool, testCtx = store, pool, context.Background()
		if err := store.WithControlPlane(testCtx, func(ctx context.Context) error { return store.SyncAuditEventTypes(ctx, business.AuditEventCatalog()) }); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return m.Run()
	}

	ctx := context.Background()
	wool.SetGlobalLogLevel(wool.DEBUG)

	fixturePrincipal, err := testdb.AskForFixturePrincipal()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fixture principal: %v\n", err)
		return 1
	}

	setupDone := testdb.MeasureSetup("infra-db", []string{"store"}, 90*time.Second)
	deps, err := sdk.WithDependencies(ctx,
		sdk.WithDebug(),
		sdk.WithExcludedDependencies("object-storage", "cache", "vault"),
		sdk.WithNamingScope("test-infra"),
		sdk.WithTimeout(90*time.Second),
		sdk.WithSilence("store"),
		fixturePrincipal,
	)
	setupDone(err)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WithDependencies: %v\n", err)
		return 1
	}
	defer func() { _ = deps.Destroy(ctx) }()
	defer releaseSuperuserGround()

	if _, err := codefly.Init(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "codefly.Init: %v\n", err)
		return 1
	}

	store, err := infra.NewPostgresStore(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewPostgresStore: %v\n", err)
		return 1
	}
	defer store.Close()

	// The audit_events.event_type foreign key (migration 116) resolves against
	// audit_event_types, which the control plane reconciles from the code catalog
	// at startup. Do the same here so an audit write in a test hits the same
	// preconditions it hits in production.
	if err := store.WithControlPlane(ctx, func(ctx context.Context) error {
		return store.SyncAuditEventTypes(ctx, business.AuditEventCatalog())
	}); err != nil {
		fmt.Fprintf(os.Stderr, "SyncAuditEventTypes: %v\n", err)
		return 1
	}

	// A test-only raw pool on the request login (app_tenant by default), for
	// the raw SQL the suite runs as that login. The store exposes no pool:
	// every Store statement runs in a library transaction.
	readWriteConnection, err := codefly.For(ctx).Service("store").Secret("postgres", "read-write-connection")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read-write connection: %v\n", err)
		return 1
	}
	pool, err := pgxpool.New(ctx, readWriteConnection)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open the test request pool: %v\n", err)
		return 1
	}
	defer pool.Close()

	testStore = store
	testPool = pool
	testCtx = ctx

	executionDone := testdb.Measure("infra-db", "test-execution", nil, 0)
	exitCode := m.Run()
	executionDone(exitCode != 0)
	return exitCode
}

// workerSQL runs one statement per transaction of a worker's database
// capability, under the worker's role: a worker exposes transactions only, so
// a test asserting on what the worker's role reads or writes does it here.
type workerSQL struct{ db *infra.WorkerDatabase }

func onWorker(db *infra.WorkerDatabase) workerSQL { return workerSQL{db: db} }

// QueryRow reads one row in a read-only worker transaction.
func (w workerSQL) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return workerRow{scan: func(dest ...any) error {
		return w.db.Read(ctx, func(ctx context.Context, tx scopedpostgres.ReadTx) error {
			return tx.QueryRow(ctx, sql, args...).Scan(dest...)
		})
	}}
}

// WriteRow reads the one row a writing statement returns, in a worker write
// transaction that commits when the scan succeeds.
func (w workerSQL) WriteRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return workerRow{scan: func(dest ...any) error {
		return w.db.Write(ctx, func(ctx context.Context, tx scopedpostgres.WriteTx) error {
			return tx.QueryRow(ctx, sql, args...).Scan(dest...)
		})
	}}
}

// Exec runs one statement in a worker write transaction.
func (w workerSQL) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	var tag pgconn.CommandTag
	err := w.db.Write(ctx, func(ctx context.Context, tx scopedpostgres.WriteTx) error {
		var err error
		tag, err = tx.Exec(ctx, sql, args...)
		return err
	})
	return tag, err
}

type workerRow struct{ scan func(dest ...any) error }

func (r workerRow) Scan(dest ...any) error { return r.scan(dest...) }

// heldWorkerTx is a worker write transaction held open across statements of
// the test, for an interleave a single callback cannot express: a producer
// that publishes and stays uncommitted while another runs. The transaction
// lives in its callback on its own goroutine; Commit and Rollback end it.
type heldWorkerTx struct {
	Tx     scopedpostgres.WriteTx
	finish chan bool
	done   chan error
	once   sync.Once
	err    error
}

var errHeldWorkerTxRolledBack = errors.New("held worker transaction rolled back by the test")

func holdWorkerWrite(t *testing.T, db *infra.WorkerDatabase) *heldWorkerTx {
	t.Helper()
	held := &heldWorkerTx{finish: make(chan bool), done: make(chan error, 1)}
	opened := make(chan scopedpostgres.WriteTx, 1)
	go func() {
		held.done <- db.Write(testCtx, func(_ context.Context, tx scopedpostgres.WriteTx) error {
			opened <- tx
			if <-held.finish {
				return nil
			}
			return errHeldWorkerTxRolledBack
		})
		close(opened)
	}()
	tx, ok := <-opened
	if !ok {
		require.NoError(t, <-held.done, "open the held worker transaction")
		t.FailNow()
	}
	held.Tx = tx
	t.Cleanup(func() { _ = held.Rollback() })
	return held
}

func (h *heldWorkerTx) end(commit bool) error {
	h.once.Do(func() {
		h.finish <- commit
		h.err = <-h.done
		if !commit && errors.Is(h.err, errHeldWorkerTxRolledBack) {
			h.err = nil
		}
	})
	return h.err
}

// Commit commits the held transaction.
func (h *heldWorkerTx) Commit() error { return h.end(true) }

// Rollback rolls the held transaction back; after Commit it does nothing.
func (h *heldWorkerTx) Rollback() error { return h.end(false) }

func TestBillingWorkerPoolUsesLeastPrivilegeBypassRole(t *testing.T) {
	pool, err := infra.NewBillingWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	var currentRole string
	var bypassRLS bool
	require.NoError(t, onWorker(pool).QueryRow(testCtx, `
		SELECT current_user, rolbypassrls
		FROM pg_roles
		WHERE rolname = current_user`).Scan(&currentRole, &bypassRLS))
	require.Equal(t, "app_billing_worker", currentRole)
	// The billing worker sees its rows through its explicit policy, never by bypassing RLS.
	require.False(t, bypassRLS)

	var planCount int
	require.NoError(t, onWorker(pool).QueryRow(testCtx, `SELECT COUNT(*) FROM plans`).Scan(&planCount))
	require.Greater(t, planCount, 0)

	var forbiddenCount int
	err = onWorker(pool).QueryRow(testCtx, `SELECT COUNT(*) FROM api_keys`).Scan(&forbiddenCount)
	require.Error(t, err, "billing worker must not inherit unrelated tenant-table access")
	err = onWorker(pool).QueryRow(testCtx, `SELECT COUNT(*) FROM job_messages`).Scan(&forbiddenCount)
	require.Error(t, err, "billing projection worker must not inherit generic job authority")
}

func TestBillingWorkerPoolReconcilesAcrossTenantRLS(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	customerID := "cus_worker_" + business.NewIDString()
	priceID := "price_worker_" + business.NewIDString()
	subscriptionID := "sub_worker_" + business.NewIDString()

	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		return testStore.SetOrgStripeCustomerID(ctx, orgID, customerID)
	}))
	var planID string
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		tx := storetx.Tx(ctx)
		return tx.QueryRow(ctx, `
			UPDATE plans SET stripe_price_id = $1
			WHERE name = 'pro'
			RETURNING id::text`, priceID).Scan(&planID)
	}))

	pool, err := infra.NewBillingWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	workerStore := pgbilling.New(pool)

	resolvedOrg, err := workerStore.OrgByStripeCustomerID(testCtx, customerID)
	require.NoError(t, err)
	require.Equal(t, orgID, resolvedOrg)
	plan, err := workerStore.PlanByStripePriceID(testCtx, priceID)
	require.NoError(t, err)
	require.Equal(t, planID, plan.ID)

	observedAt := time.Now().UTC()
	require.NoError(t, workerStore.UpsertSubscription(testCtx, billing.SubscriptionUpsert{
		OrgID: orgID, PlanID: planID, Status: "active",
		StripeSubscriptionID: subscriptionID,
		StateObservedAt:      observedAt,
	}))

	var storedOrgID, storedPlanID string
	require.NoError(t, onWorker(pool).QueryRow(testCtx, `
		SELECT org_id::text, plan_id::text
		FROM subscriptions
		WHERE stripe_subscription_id = $1`, subscriptionID).Scan(&storedOrgID, &storedPlanID))
	require.Equal(t, orgID, storedOrgID)
	require.Equal(t, planID, storedPlanID)
}

// seedUser inserts a minimal user and returns its UUID.
func seedUser(t *testing.T) string {
	t.Helper()
	id := business.NewIDString()
	email := fmt.Sprintf("user-%s@test.local", id)
	// users is RLS-protected (WITH CHECK: self or System); a fixture bootstrap
	// has no caller identity yet, so seed under the audited System bypass.
	require.NoError(t, testStore.As(business.System()).Within(testCtx, func(ctx context.Context) error {
		tx := storetx.Tx(ctx)
		_, err := tx.Exec(ctx,
			`INSERT INTO users (uuid, primary_email, status) VALUES ($1, $2, 'active')`, id, email)
		return err
	}))
	return id
}

// seedOrg inserts a minimal organization and returns its ID.
// organizations is RLS-protected (Phase 2F); seed under WithControlPlane.
// We grab the tx from ctx instead of using testPool — testPool would
// check out a fresh app_tenant connection that doesn't see the
// app_control_plane role installed by WithControlPlane.
func seedOrg(t *testing.T, ownerID string) string {
	t.Helper()
	id := business.NewIDString()
	slug := fmt.Sprintf("org-%s", id)
	require.NoError(t, testStore.WithControlPlane(testCtx, func(ctx context.Context) error {
		tx := storetx.Tx(ctx)
		_, err := tx.Exec(ctx,
			`INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'Test Org', $2, $3)`,
			id, slug, ownerID)
		return err
	}))
	return id
}

// seedOrgMember adds a membership row via the domain method as a tenant-scoped
// identity — organization_members is RLS-gated (org_id = codefly.current_tenant_id), so
// the identity's OrgID satisfies the WITH CHECK. No raw SQL, no bypass.
func seedOrgMember(t *testing.T, orgID, userID string) {
	t.Helper()
	require.NoError(t, testStore.As(business.Identity{OrgID: orgID}).AddOrgMember(testCtx, userID, "member"))
}

// ============================================================================
// Webhook Subscription tests
// ============================================================================

func TestCreateAndListWebhookSubscriptions(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)

	sub := &business.WebhookSubscription{
		ID:              business.NewIDString(),
		OrgID:           orgID,
		URL:             "https://example.com/hook",
		SecretEncrypted: "encrypted:s3cret",
		Events:          []string{"user.registered", "org.created"},
		Description:     "Test hook",
		Active:          true,
	}
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		if err := testStore.CreateWebhookSubscription(ctx, sub); err != nil {
			return err
		}
		subs, err := testStore.ListWebhookSubscriptions(ctx, orgID)
		require.NoError(t, err)
		require.Len(t, subs, 1)
		require.Equal(t, sub.ID, subs[0].ID)
		require.Equal(t, sub.URL, subs[0].URL)
		require.Equal(t, sub.SecretEncrypted, subs[0].SecretEncrypted)
		require.Equal(t, sub.Events, subs[0].Events)
		require.Equal(t, sub.Description, subs[0].Description)
		require.True(t, subs[0].Active)
		return nil
	}))
}

func TestDeleteWebhookSubscription(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)

	sub := &business.WebhookSubscription{
		ID:              business.NewIDString(),
		OrgID:           orgID,
		URL:             "https://example.com/hook-del",
		SecretEncrypted: "encrypted:sec",
		Events:          []string{"user.deleted"},
		Active:          true,
	}
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		require.NoError(t, testStore.CreateWebhookSubscription(ctx, sub))
		require.NoError(t, testStore.DeleteWebhookSubscription(ctx, sub.ID))
		subs, err := testStore.ListWebhookSubscriptions(ctx, orgID)
		require.NoError(t, err)
		require.Empty(t, subs)
		return nil
	}))
}

func TestCreateAndListWebhookDeliveries(t *testing.T) {
	userID := seedUser(t)
	orgID := seedOrg(t, userID)

	sub := &business.WebhookSubscription{
		ID: business.NewIDString(), OrgID: orgID,
		URL: "https://example.com/hook-delivery", SecretEncrypted: "encrypted:sec",
		Events: []string{"user.registered"}, Active: true,
	}
	delivery := &business.WebhookDelivery{
		ID: business.NewIDString(), SubscriptionID: sub.ID,
		EventType: "user.registered", Payload: `{"user_id":"123"}`,
		Status: "pending", AttemptCount: 0,
	}
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		require.NoError(t, testStore.CreateWebhookSubscription(ctx, sub))
		require.NoError(t, testStore.CreateWebhookDelivery(ctx, delivery))
		deliveries, err := testStore.ListWebhookDeliveries(ctx, sub.ID, 10)
		require.NoError(t, err)
		require.Len(t, deliveries, 1)
		require.Equal(t, delivery.ID, deliveries[0].ID)
		require.Equal(t, "user.registered", deliveries[0].EventType)
		require.JSONEq(t, `{"user_id":"123"}`, deliveries[0].Payload)
		require.Equal(t, "pending", deliveries[0].Status)
		return nil
	}))
}

func TestDurableAuditEmitterCreatesWebhookOutboxAtomically(t *testing.T) {
	// Guarded, because the handler runs on the server's goroutine and the
	// assertions run on the test's. The round trip happens to establish
	// happens-before in practice, which is exactly why an unguarded version
	// passes until -race or a scheduling change says otherwise.
	var captureMutex sync.Mutex
	var receivedBody []byte
	var receivedDeliveryID, receivedEventID string
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		captureMutex.Lock()
		receivedBody = body
		receivedDeliveryID = r.Header.Get("X-Webhook-Delivery-ID")
		receivedEventID = r.Header.Get("X-Webhook-Event-ID")
		captureMutex.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(endpoint.Close)

	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	eventID := business.NewIDString()
	// A registered type: audit_events.event_type is a foreign key into the
	// registry from migration 116 on. The subscription is still isolated — the
	// org is freshly seeded and the fan-out lookup runs under its RLS scope.
	eventType := string(business.EventUserUpdated)
	sub := &business.WebhookSubscription{
		ID: business.NewIDString(), OrgID: orgID,
		URL: endpoint.URL, SecretEncrypted: "test-signing-secret",
		Events: []string{eventType}, Active: true,
	}
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		if err := testStore.CreateWebhookSubscription(ctx, sub); err != nil {
			return err
		}
		return testStore.SyncWebhookEventSubscriptions(ctx, orgID, sub.ID, sub.Events)
	}))

	relayPool, err := infra.NewJobWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(relayPool.Close)
	transport := infra.NewPostgresEventTransport(
		infra.NewPostgresJobStore(relayPool), relayPool, "audit-webhook-"+business.NewIDString(), time.Second,
		infra.WithWebhookRelay(infra.NewPostgresWebhookRelay(testStore)),
	)

	emitter, err := business.NewDurableAuditEmitter(testStore, testStore,
		business.WithDomainEventTransport(transport))
	require.NoError(t, err)
	emitter.Emit(testCtx, business.AuditEntry{
		ID: eventID, ActorID: userID, ActorType: "user",
		EventType: business.EventType(eventType), Resource: "user", ResourceID: userID, OrgID: orgID,
		Payload:   map[string]any{"source": "integration-test"},
		CreatedAt: time.Now().UTC(),
	})
	// The audit record and its event commit together; fan-out is the relay's
	// work afterwards, which is what the emitter no longer does itself.
	// Relay until THIS event has fanned out, for the same reason the delivery
	// loop below exists: `relayed >= 1` is satisfied by any other test's event
	// sitting ahead of this one in the shared relay. It did not cause a failure
	// here — the fan-out happened to land in the first pass — which is precisely
	// what makes it worth fixing now rather than when it starts failing.
	//
	// The subscription scopes the read, so draining other events is harmless;
	// what must not happen is concluding from a count that ours was among them.
	var deliveries []*business.WebhookDelivery
	for pass := 0; pass < 50 && len(deliveries) == 0; pass++ {
		relayed, relayErr := transport.RelayOnce(testCtx)
		require.NoError(t, relayErr)
		require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
			var listErr error
			deliveries, listErr = testStore.ListWebhookDeliveries(ctx, sub.ID, 10)
			return listErr
		}))
		if relayed == 0 && len(deliveries) == 0 {
			break
		}
	}
	require.Len(t, deliveries, 1,
		"event %s never fanned out to subscription %s after draining the shared relay", eventID, sub.ID)
	require.Equal(t, eventID, deliveries[0].EventID)
	require.Equal(t, eventID, deliveries[0].OutboxEventID)
	require.Equal(t, "pending", deliveries[0].Status)

	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(deliveries[0].Payload), &payload))
	require.Equal(t, eventID, payload["id"])
	require.Equal(t, eventType, payload["event_type"])
	require.Equal(t, deliveries[0].ID, payload["delivery_id"])

	jobPool, err := infra.NewJobWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(jobPool.Close)
	projectionPool, err := infra.NewWebhookProjectionPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(projectionPool.Close)
	projection := infra.NewPostgresWebhookProjection(projectionPool)
	handler, err := business.NewOutboundWebhookJobHandler(
		projection,
		business.NewWebhookSenderWithClient(webhookProjectionCipher{}, endpoint.Client()),
	)
	require.NoError(t, err)
	worker, err := jobs.NewWorker(jobs.WorkerConfig{
		Store: infra.NewPostgresJobStore(jobPool), Queue: business.OutboundWebhookQueue,
		Handler: handler, WorkerID: "outbound-webhook-integration", BatchSize: 100,
	})
	require.NoError(t, err)
	// Run until THIS delivery arrives, rather than once with a count.
	//
	// `OutboundWebhookQueue` is shared by every test in this package, so a
	// single RunOnce with BatchSize 100 claims whatever is at the head of the
	// queue — and `require.Positive(processed)` is satisfied by a hundred OTHER
	// tests' jobs while this one's sits behind them. That is what made this test
	// fail: not contention for a row, but an assertion on a COUNT where an
	// IDENTITY was meant. The same shape as asserting a suite ran because the
	// exit code was zero.
	//
	// Bounded, so a genuinely undelivered job fails rather than hanging, and the
	// failure names what was being waited for instead of reporting an empty
	// string.
	var delivered bool
	for pass := 0; pass < 50 && !delivered; pass++ {
		processed, runErr := worker.RunOnce(testCtx)
		require.NoError(t, runErr)
		captureMutex.Lock()
		delivered = receivedDeliveryID == deliveries[0].ID
		captureMutex.Unlock()
		if processed == 0 && !delivered {
			// Nothing left to claim and ours never came: a real failure, and
			// looping further would only turn it into a timeout.
			break
		}
	}
	captureMutex.Lock()
	gotBody, gotDeliveryID, gotEventID := string(receivedBody), receivedDeliveryID, receivedEventID
	captureMutex.Unlock()

	require.True(t, delivered,
		"delivery %s for event %s never reached the endpoint after draining the shared %s queue; "+
			"last delivery seen was %q",
		deliveries[0].ID, eventID, business.OutboundWebhookQueue, gotDeliveryID)
	require.Equal(t, deliveries[0].Payload, gotBody)
	require.Equal(t, deliveries[0].ID, gotDeliveryID)
	require.Equal(t, eventID, gotEventID)

	var jobState string
	var jobAttempts int
	require.NoError(t, onWorker(jobPool).QueryRow(testCtx, `
		SELECT state, attempt_count
		FROM job_messages
		WHERE direction = 'outbox' AND queue = $1 AND idempotency_key = $2`,
		business.OutboundWebhookQueue, deliveries[0].ID,
	).Scan(&jobState, &jobAttempts))
	require.Equal(t, "succeeded", jobState)
	require.Equal(t, 1, jobAttempts)

	var updated *business.WebhookDelivery
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		updated, err = testStore.GetWebhookDelivery(ctx, deliveries[0].ID)
		return err
	}))
	require.Equal(t, "delivered", updated.Status)
	require.Equal(t, http.StatusNoContent, updated.HTTPStatus)
	require.Equal(t, 1, updated.AttemptCount)
	require.NotNil(t, updated.DeliveredAt)

	var currentRole string
	require.NoError(t, onWorker(projectionPool).QueryRow(testCtx, `SELECT current_user`).Scan(&currentRole))
	require.Equal(t, "app_webhook_worker", currentRole)
	var forbidden int
	require.Error(t, onWorker(projectionPool).QueryRow(testCtx, `SELECT COUNT(*) FROM job_messages`).Scan(&forbidden))

	var specializedColumnCount int
	require.NoError(t, testPool.QueryRow(testCtx, `
		SELECT COUNT(*)
		FROM information_schema.columns
		WHERE table_schema = 'public'
		  AND table_name = 'webhook_deliveries'
		  AND column_name IN (
		      'max_attempts', 'next_retry_at', 'lease_owner', 'lease_expires_at',
		      'last_error', 'dead_lettered_at'
		  )`,
	).Scan(&specializedColumnCount))
	require.Zero(t, specializedColumnCount)

	// A duplicate event insert rolls the entire transaction back; the partial
	// unique outbox key also prevents a second endpoint row for the same event.
	emitter.Emit(testCtx, business.AuditEntry{
		ID: eventID, ActorType: "system", EventType: business.EventType(eventType), OrgID: orgID,
	})
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		again, err := testStore.ListWebhookDeliveries(ctx, sub.ID, 10)
		require.Len(t, again, 1)
		return err
	}))
}

func TestManualWebhookCommandsUseTransactionalGenericOutbox(t *testing.T) {
	jobPool, err := infra.NewJobWorkerPool(testCtx)
	require.NoError(t, err)
	t.Cleanup(jobPool.Close)

	userID := seedUser(t)
	orgID := seedOrg(t, userID)
	subscription := &business.WebhookSubscription{
		ID: business.NewIDString(), OrgID: orgID, URL: "https://hooks.example.com/events",
		SecretEncrypted: "test-signing-secret", Events: []string{"webhook.test"}, Active: true,
	}
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		return testStore.CreateWebhookSubscription(ctx, subscription)
	}))

	service, err := business.NewService(testStore)
	require.NoError(t, err)
	service.SetWebhookJobProducer(rejectingWebhookJobProducer{})
	_, err = service.TestWebhook(testCtx, orgID, subscription.ID, "")
	require.ErrorContains(t, err, "reject generated webhook job")
	require.NoError(t, testStore.WithOrgTx(testCtx, orgID, func(ctx context.Context) error {
		deliveries, err := testStore.ListWebhookDeliveries(ctx, subscription.ID, 10)
		require.Empty(t, deliveries, "job failure must roll back delivery history")
		return err
	}))

	service.SetWebhookJobProducer(testStore)
	testDelivery, err := service.TestWebhook(testCtx, orgID, subscription.ID, "")
	require.NoError(t, err)
	require.Equal(t, "pending", testDelivery.Status)
	require.Empty(t, testDelivery.OutboxEventID)

	var encoded []byte
	require.NoError(t, onWorker(jobPool).QueryRow(testCtx, `
		SELECT payload
		FROM job_messages
		WHERE direction = 'outbox' AND queue = $1 AND idempotency_key = $2`,
		business.OutboundWebhookQueue, testDelivery.ID,
	).Scan(&encoded))
	workload := &webhooksv1.OutboundWebhookJob{}
	require.NoError(t, proto.Unmarshal(encoded, workload))
	require.Equal(t, testDelivery.ID, workload.GetDeliveryId())
	require.Equal(t, testDelivery.EventID, workload.GetEventId())
	require.Equal(t, []byte(testDelivery.Payload), workload.GetRawBody())

	replay, err := service.ReplayWebhookDelivery(
		testCtx,
		business.AuditActor{ID: userID, Type: business.ActorTypeUser},
		orgID, testDelivery.ID,
	)
	require.NoError(t, err)
	require.NotEqual(t, testDelivery.ID, replay.ID)
	require.Equal(t, testDelivery.EventID, replay.EventID)
	require.Equal(t, testDelivery.Payload, replay.Payload)
	require.Empty(t, replay.OutboxEventID)
	require.NoError(t, onWorker(jobPool).QueryRow(testCtx, `
		SELECT payload
		FROM job_messages
		WHERE direction = 'outbox' AND queue = $1 AND idempotency_key = $2`,
		business.OutboundWebhookQueue, replay.ID,
	).Scan(&encoded))
	require.NoError(t, proto.Unmarshal(encoded, workload))
	require.Equal(t, replay.ID, workload.GetDeliveryId())
	require.Equal(t, testDelivery.EventID, workload.GetEventId())
	require.Equal(t, []byte(testDelivery.Payload), workload.GetRawBody())
}
