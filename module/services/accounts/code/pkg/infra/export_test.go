package infra

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	jobsv1 "accounts/pkg/gen/saas/jobs/v1"
	"accounts/pkg/infra/internal/txbind"

	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IdentityScopeProbe exposes the scope query ListAdministeredOrganizations runs,
// so a test can assert what admits a control-plane transaction. Deciding on the
// role attribute rather than the assumed role is invisible on a profile that
// grants BYPASSRLS and fatal on the managed one, which grants none.
const IdentityScopeProbe = identityScopeProbe

// ControlPlaneDatabaseRole is the role withControlPlaneTx assumes.
const ControlPlaneDatabaseRole = controlPlaneDatabaseRole

// LoginAuthority is what a connection's login can reach, as startup reads it.
type LoginAuthority = loginAuthority

// InspectLoginAuthority reads the authority every new request connection judges
// its login by, so the suite pins exactly what requireRequestLoginAuthority
// refuses.
func InspectLoginAuthority(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) (LoginAuthority, error) {
	return inspectLoginAuthority(ctx, q, requestLoginBoundary)
}

// BeyondTenant lists what authority reaches past the tenant boundary.
func BeyondTenant(authority LoginAuthority) []string { return authority.beyondTenant() }

// StoreOnPool wraps pool as a store whose request boundary runs on that one
// pool for both of its logins, through the same scope settings, aliases and
// roles the production Store uses, so a test can see what WithOrgTx,
// WithUserTx and As(identity) leave on a connection it holds itself. Only
// writes are meaningful: the pool's login is the request login, which cannot
// assume the read role.
func StoreOnPool(pool *pgxpool.Pool) (*PostgresStore, error) {
	requests, err := scopedpostgres.NewStore(pool, pool, refuseUnbound, requestRoles,
		scopedpostgres.WithScopeSettings(TenantScopeSetting, UserScopeSetting),
		scopedpostgres.WithTenantSettingAliases(LegacyTenantScopeSetting),
		scopedpostgres.WithUserSettingAliases(LegacyUserScopeSetting),
		scopedpostgres.WithoutNestedTransactions(),
	)
	if err != nil {
		return nil, err
	}
	return &PostgresStore{Close: pool.Close, requests: requests}, nil
}

// UseMemberPermissions replaces the generated catalog's member grant for one
// test, so the SQL branch is exercised without a composed catalog.
func UseMemberPermissions(held func(resource, action string) bool) (restore func()) {
	previous := isMemberPermission
	isMemberPermission = held
	return func() { isMemberPermission = previous }
}

// InspectReaderAuthority reads the authority the scoped reader's capability is
// judged by, so the suite pins exactly what requireReaderLoginAuthority refuses
// and can assert that a correctly provisioned reader holds nothing beyond it.
func InspectReaderAuthority(ctx context.Context, conn interface {
	SendBatch(context.Context, *pgx.Batch) pgx.BatchResults
}) (LoginAuthority, error) {
	return inspectReaderAuthority(ctx, conn)
}

// BeyondReadOnly lists what authority reaches past a read-only capability.
func BeyondReadOnly(authority LoginAuthority) []string { return authority.beyondReadOnly() }

// RequireReaderLoginAuthority is the judgement verifyReaderLogin applies to the
// read-only capability at startup.
func RequireReaderLoginAuthority(ctx context.Context, conn interface {
	SendBatch(context.Context, *pgx.Batch) pgx.BatchResults
}) error {
	return requireReaderLoginAuthority(ctx, conn)
}

// OpenRequestStore exposes the request boundary's constructor, so the suite
// can exercise the reader and writer capability policies it installs and the
// roles it verifies, independently of everything else
// NewPostgresStoreWithCapabilities opens. OpenStore pings both pools and
// VerifyRoles assumes each role, so a capability whose login is widened or
// lacks its role is refused here rather than on first use.
func OpenRequestStore(ctx context.Context, readOnlyConnection, readWriteConnection string) (*scopedpostgres.Store, func(), error) {
	return openRequestStore(ctx, readOnlyConnection, readWriteConnection, nil, true)
}

// RequestCapability is the Binding of one request transaction, exactly as
// WithOrgTx, WithUserTx and the scoped reads mint it, for a store the suite
// opened with OpenRequestStore.
func RequestCapability(store *scopedpostgres.Store, orgID, userID string, write bool) (*scopedpostgres.Capability, error) {
	access := scopedpostgres.Read
	if write {
		access = scopedpostgres.ReadWrite
	}
	return requestCapability(store, orgID, userID, access)
}

// BindControlPlaneTx binds tx to ctx as a control-plane transaction, exactly as
// WithControlPlane binds its own, so a test can hand a store method a
// transaction it opened itself.
//
// The binding key is internal to pkg/infra by design: only the code that opens
// a transaction may say what authority it carries, so nothing outside can forge
// one. Before that, a caller could inject a transaction with a plain string
// context key; a test still doing so is not refused, it is silently ignored,
// and the store method falls back to the request pool — where a control-plane
// operation fails on a permission it would never have lacked. This is the
// supported way to do it.
func BindControlPlaneTx(ctx context.Context, tx pgx.Tx) context.Context {
	return txbind.BindControlPlane(ctx, tx)
}

// ExecAsControlPlane runs one statement inside a real control-plane
// transaction, for test states no tenant write path produces directly (an
// expiry that has already passed, a role demoted behind the API's back).
//
// It exists because the obvious shortcut is silently wrong. A test outside this
// package cannot reach the transaction WithControlPlane opens — the binding key
// is internal by design, so that only the code opening a transaction may say
// what authority it carries. A test that pulled the transaction out of the
// context with a plain string key (`ctx.Value("tx").(pgx.Tx)`) worked only for
// as long as that was the binding, and when the binding moved it did not start
// failing on a permission: it read nil and panicked, which is the better of the
// two outcomes. The other, described on BindControlPlaneTx above, is a silent
// fall back to the request pool.
//
// Routing through WithControlPlane keeps the role handling in exactly one
// place, so a test cannot run as the control plane in a way production never
// does.
func (s *PostgresStore) ExecAsControlPlane(ctx context.Context, sql string, args ...any) error {
	return s.WithControlPlane(ctx, func(ctx context.Context) error {
		_, err := s.getQueryExecutor(ctx).Exec(ctx, sql, args...)
		return err
	})
}

// ScanAsControlPlane reads one row as the control plane, for a test asserting on
// a column no store method returns.
//
// It goes through WithControlPlane like its Exec counterpart rather than fishing
// the transaction out of the context: the context key is internal to pkg/infra
// by design, so a plain-string lookup is not refused — it reads nil, and the
// query silently falls back to the request pool where it would fail on a
// permission it should never have lacked.
func (s *PostgresStore) ScanAsControlPlane(
	ctx context.Context, sql string, into []any, args ...any,
) error {
	return s.WithControlPlane(ctx, func(ctx context.Context) error {
		return s.getQueryExecutor(ctx).QueryRow(ctx, sql, args...).Scan(into...)
	})
}

// ReadSolutionHostKeyVerifier exposes file loading without making the production
// anchor configurable. Only tests may supply a directory.
var ReadSolutionHostKeyVerifier = readSolutionHostKeyVerifier
var NewSolutionHostKeyVerifierFrom = newSolutionHostKeyVerifier

// NewKubernetesClientForTest points the client at a test API server, using a
// throwaway token file.
//
// Exported for tests so the TokenReview path is exercised over real HTTP against
// a real handler: a fake CLIENT would let the AUDIENCE go unsent and untested
// while looking identical, and the audience is the thing that stops a token
// minted for another service authenticating here.
func NewKubernetesClientForTest(t testingT, server *httptest.Server) *KubernetesClient {
	t.Helper()
	directory := t.TempDir()
	path := filepath.Join(directory, "token")
	if err := os.WriteFile(path, []byte("host-own-token"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	return NewKubernetesClientForTestWithToken(t, server, path)
}

// NewKubernetesClientForTestWithToken is the same with a caller-owned token
// file, so a test can rotate it mid-run.
func NewKubernetesClientForTestWithToken(t testingT, server *httptest.Server, tokenPath string) *KubernetesClient {
	t.Helper()
	return &KubernetesClient{
		endpoint:  server.URL,
		tokenPath: tokenPath,
		http:      server.Client(),
	}
}

// NewKubernetesClientInCluster builds a client the way NewKubernetesClient
// does — the same construction, roots and redirect refusal — for a pod whose
// kubelet projected this CA bundle, this token and this namespace, with
// KUBERNETES_SERVICE_HOST/PORT pointing at endpoint.
func NewKubernetesClientInCluster(t testingT, endpoint string, authority []byte, token, namespace string) *KubernetesClient {
	t.Helper()
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "token")
	namespacePath := filepath.Join(directory, "namespace")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.WriteFile(namespacePath, []byte(namespace), 0o600); err != nil {
		t.Fatalf("write namespace: %v", err)
	}
	client, err := kubernetesClientFrom(endpoint, authority, tokenPath, namespacePath)
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	return client
}

// WithProjectedAuthorityForTest replaces the CA bundle a client believes the
// kubelet projected, so a test can hand it a bundle naming more than one
// cluster, or none.
func WithProjectedAuthorityForTest(client *KubernetesClient, bundle []byte) *KubernetesClient {
	client.authority = bundle
	return client
}

// WithInitialRootsForTest widens the roots a client was CONSTRUCTED with, so a
// test can prove a local binding replaces them rather than relying on how the
// client happened to be built.
func WithInitialRootsForTest(client *KubernetesClient, roots []byte) *KubernetesClient {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(roots)
	client.http = newKubernetesHTTPClient(pool)
	return client
}

// testingT is the sliver of *testing.T these helpers need, so export_test.go
// does not import testing into the production package's namespace.
type testingT interface {
	Helper()
	TempDir() string
	Fatalf(string, ...any)
}

// EnvelopedColumn is one enveloped column as the re-seal inventory declares it.
// Exposed so a database-backed test can hold the inventory against the live
// schema: the crypto-shredding guard keys off OrgColumn, so an entry that omits
// it on a table that HAS an org_id is swept for an organization that holds its
// own key.
type EnvelopedColumn struct {
	Table, Column, OrgColumn string
}

// EnvelopedColumns is the re-seal inventory, for that test.
func EnvelopedColumns() []EnvelopedColumn {
	out := make([]EnvelopedColumn, 0, len(envelopedColumns))
	for _, column := range envelopedColumns {
		out = append(out, EnvelopedColumn{
			Table: column.table, Column: column.column, OrgColumn: column.orgColumn,
		})
	}
	return out
}

// ProjectedTokenForTest is a JWT-shaped projected ServiceAccount token valid
// for lifetime. Its signature is whatever API server the test stands up to
// judge; a module mint reads its iat and exp once that server authenticates it.
func ProjectedTokenForTest(lifetime time.Duration) string {
	now := time.Now().Unix()
	claims, _ := json.Marshal(map[string]any{"iat": now, "exp": now + int64(lifetime/time.Second)})
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"RS256"}`)) + "." + encode(claims) + "." + encode([]byte("signature"))
}

// ScopeSettingPolicy is one policy as the startup catalog check reads it.
type ScopeSettingPolicy = scopeSettingPolicy

// ScopeSettingRefusal is the decision requireCatalogReadsScopeSettings makes
// over what it read, so the suite can state a catalog — notably the one from
// before migration 65, every policy reading the retired names alone — without
// standing a second database to hold it.
func ScopeSettingRefusal(judged []ScopeSettingPolicy) error { return scopeSettingRefusal(judged) }

// RequireCatalogReadsScopeSettings is the refusal startup applies, query and
// decision together, against whatever connection the caller hands it.
func RequireCatalogReadsScopeSettings(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) error {
	return requireCatalogReadsScopeSettings(ctx, q)
}

// AuthoritySnapshotStatements is how many statements the authority snapshot
// ctx carries has sent to the database so far, and how many it answered from
// a result it kept. Zero and zero outside a snapshot.
func AuthoritySnapshotStatements(ctx context.Context) (sent, replayed int) {
	snap, ok := ctx.Value(authoritySnapshotKey{}).(*authoritySnapshot)
	if !ok {
		return 0, 0
	}
	snap.reads.mu.Lock()
	defer snap.reads.mu.Unlock()
	return snap.reads.sent, snap.reads.replayed
}

// AuthoritySnapshotServes is whether a Read of s under ctx is answered from
// the question's snapshot rather than a transaction of its own.
func AuthoritySnapshotServes(ctx context.Context, s *PostgresStore) bool {
	return snapshotOf(ctx, s) != nil
}

// AuthoritySnapshotQuery sends sql through the snapshot ctx carries, as a
// source's statement inside one Read is sent, even once a failure has ended
// it for later Reads. False when ctx carries none.
func AuthoritySnapshotQuery(ctx context.Context, sql string) (bool, error) {
	snap, ok := ctx.Value(authoritySnapshotKey{}).(*authoritySnapshot)
	if !ok {
		return false, nil
	}
	var out any
	return true, snap.reads.QueryRow(snap.ctx, sql).Scan(&out)
}

// QueryOnModuleAuthorityFence runs one statement on the held module-authority
// fence ctx carries — the transaction BeginModuleAuthorityUse holds and
// LiveModuleAuthority locks through — so a test can take the fence's lock and
// read what the fence runs as without seeding an installation.
func QueryOnModuleAuthorityFence(ctx context.Context, sql string, into ...any) error {
	use, ok := ctx.Value(moduleAuthorityUseKey{}).(*moduleAuthorityUse)
	if !ok {
		return ErrNoStoreTransaction
	}
	return use.held.QueryRow(use.fenced, sql).Scan(into...)
}

// AsJobWorker is the installation paths' switch to app_job_worker, bound to
// org, inside the control-plane write transaction ctx carries.
func AsJobWorker(ctx context.Context, org string, fn func(context.Context, QueryExecutor) error) error {
	return asJobWorker(ctx, scopedpostgres.Scope{Tenant: org}, fn)
}

// InsertInstallationJob enqueues req for org on the transaction ctx carries,
// exactly as the installation paths do: inside a control-plane transaction it
// switches to app_job_worker bound to org for the insert and back.
func InsertInstallationJob(ctx context.Context, org string, req *jobsv1.EnqueueJobRequest) (*jobsv1.EnqueueJobResponse, error) {
	return insertInstallationJob(ctx, storetxExecutor(ctx), org, req)
}

func storetxExecutor(ctx context.Context) QueryExecutor {
	if bound, ok := txbind.Lookup(ctx); ok {
		return bound.Tx
	}
	return unscopedExecutor{}
}

// ControlPlaneKinds names every kind of control-plane transaction, in the
// order the pairing test walks them.
var ControlPlaneKinds = []string{"write", "read", "serializable", "read committed", "independent"}

var controlPlaneKindsByName = map[string]controlPlaneKind{
	"write":          controlPlaneWrite,
	"read":           controlPlaneReadOnly,
	"serializable":   controlPlaneSerializableWrite,
	"read committed": controlPlaneReadCommittedWrite,
	"independent":    controlPlaneIndependentWrite,
}

// WithControlPlaneKind runs fn in a control-plane transaction of the named
// kind, exactly as the store's own methods ask for one.
func (s *PostgresStore) WithControlPlaneKind(ctx context.Context, kind string, fn func(context.Context) error) error {
	k, ok := controlPlaneKindsByName[kind]
	if !ok {
		return errors.New("unknown control-plane transaction kind " + kind)
	}
	return s.withControlPlaneKind(ctx, k, fn)
}
