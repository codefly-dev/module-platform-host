package adapters

// The restart part of the production profile (conformance.RunProduction):
// a host of this package that is stopped and started again over the same
// Postgres, and the hooks of conformance.RestartCase that act on whichever
// start is serving.
//
// What a start is. start builds everything accounts builds when it starts: a
// store (new connection pools on the store's own address), a business
// service over it, the session and audit wiring, the selected fixture applied
// again (as work.go applies it at every start), the delivery verifier, the
// authority core and its boot reconciliation, the package's servers
// configured for it, and a listener of its own. stop closes all of it. A
// start is handed a restartConfiguration and nothing else: values (key seeds,
// names, pinned key ids), never an object an earlier start built, so what a
// start knows of the one before it is what Postgres holds.
//
// A start is keyed as work.go keys accounts: one signing key, which signs
// access tokens and is the Work Context ring's first, handed to the
// permissions plugin under the minter's id for it before the servers are
// built. Building the servers (NewGrpServer, configurePermissionServerKeys)
// is then what opens the key ring and builds the authority core, as it is in
// the binary; the harness calls neither itself.
//
// What a start is not. A restart is not another operating-system process:
// the package's servers are package-level values (service,
// workContextSingleton), reconfigured by a start rather than made again, and
// accounts' binary is not what runs (work.go's wiring is mirrored here, as it
// is in runHostInterfaceFixture). A second replica is another process
// (host_interface_replica_process_test.go): this same start, in a process of
// its own. Two things stand outside the host and outlive
// it, as they do in a deployment: the cluster that reviews workload
// credentials (restartableHost.pods, replayed into a new executiontest
// cluster at every start) and the artifact source of the one page payload.
// The access-token revocation list, which production keeps in the cache and
// this package's harness in memory, is made empty at every start: what a
// restart case reads of an ended session is read from Postgres alone.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/network"
	"github.com/codefly-dev/core/sdk"
	"github.com/codefly-dev/core/workcontext"
	codefly "github.com/codefly-dev/sdk-go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"accounts/fixtures"
	"accounts/internal/deliverytest"
	"accounts/pkg/auth"
	Package "accounts/pkg/auth/dev"
	ed25519minter "accounts/pkg/auth/ed25519"
	pgauth "accounts/pkg/auth/pg"
	"accounts/pkg/business"
	"accounts/pkg/business/executiontest"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	sessionv1 "accounts/pkg/gen/host/session/v1"
	"accounts/pkg/infra"
	"accounts/pkg/infra/storetx"
	"accounts/pkg/permissionsplugin"
)

// restartFixtureName is the fixture the restarted host selects, in testdata.
const restartFixtureName = "host-production-restart"

// restartSeededTarget is the host's own target the fixture installs at Acme.
const restartSeededTarget = "restart-desk"

// restartShelf is a second target of the host's own that the fixture installs.
const restartShelf = "restart-shelf"

// restartSeededToken signs in the person the fixture grants restartSeededRole
// on that installation, directly.
const restartSeededToken, restartSeededRole = "fixture-remi", "user"

// restartConfiguration is what a start reads besides its store: the values a
// deployment's configuration holds. Every start derives its keys and its
// pinned release key from it again.
type restartConfiguration struct {
	// Fixture is the selected fixture's name; FixturePath its file.
	Fixture, FixturePath string
	// Issuer is the issuer Work Contexts name. SigningSeed is the seed of the
	// host's one signing key, as its key service delivers it at every start:
	// it signs access tokens and is the Work Context ring's first key, under
	// the id the minter derives from it.
	Issuer      string
	SigningSeed [ed25519.SeedSize]byte
	// CustodyKey is the key of the key service that seals the ring's later
	// key versions (productionKeyCustody).
	CustodyKey [32]byte
	// Coordinate and Domain are this host's delivery coordinate and the
	// ownership domain its pinned release key (ReleaseKey) signs for.
	Coordinate, Domain, ReleaseKey string
	// InProcessModules is the modules this host permits the in-process
	// enforcement profile, as an operator lists them in
	// AUTHORITY_IN_PROCESS_MODULES; empty lists none. A start reads it as the
	// boot reads the setting, so a test changes it between two starts as an
	// operator changes it between two rollouts.
	InProcessModules string
}

// restartPod is one workload the cluster runs: the token projected into it.
type restartPod struct {
	Token    string
	Workload executiontest.Workload
}

// restartableHost is accounts, started over the test's store, that can be
// stopped and started again. Everything a caller reads of the host it reads
// through process(), the start serving now: nothing of an earlier start is
// kept.
type restartableHost struct {
	ctx context.Context
	cfg restartConfiguration
	// pagePayload and pageSource are the one signed page payload and the
	// artifact source that serves it, which is not the host's.
	pagePayload *solutionhost.FrontendPayload
	pageSource  conformancePageSource
	// releaseSigner is the release key deliveries are signed with: the
	// deliverer's, which the host pins by id and public half alone.
	releaseSigner *solutionhost.InMemorySigner
	// custody is how the host keeps its ring's keys: the key service that
	// seals each key version a rotation creates. It is not the host's either,
	// and every start is handed the same one, as every start of a deployment
	// reaches the same key service: a version sealed by one start is opened by
	// the next.
	custody business.WorkContextKeyCustody

	mu sync.Mutex
	// pods is the cluster's record, which is not the host's either.
	pods    []restartPod
	running *restartProcess
	starts  int
}

// restartProcess is one start of the host.
type restartProcess struct {
	store   *infra.PostgresStore
	svc     *business.Service
	core    *authority.Service
	cluster *executiontest.Cluster
	conn    *grpc.ClientConn
	// closeConn closes conn, the client's connection to this start.
	closeConn func()
	// port is the port this start's listener serves on; keyID the id the
	// minter derives from the signing key.
	port  uint16
	keyID string
	// installations are the fixture's declared installations, as this start
	// read them.
	installations *fixtures.Installations
	// reconcile is one delivery pass of this start's reconciler.
	reconcile func(context.Context) error
	closers   []func()
}

func (p *restartProcess) stop() {
	for i := len(p.closers) - 1; i >= 0; i-- {
		p.closers[i]()
	}
	p.closers = nil
}

// newRestartableHost starts accounts for the first time over the store the
// test's dependencies run, with a configuration made for this test.
func newRestartableHost(t *testing.T, ctx context.Context) *restartableHost {
	t.Helper()
	path := restartFixturePath(t)
	t.Setenv("DEV_FIXTURE_PATH", path)
	cfg := restartConfiguration{
		Fixture: restartFixtureName, FixturePath: path,
		Issuer:      "https://accounts.restart.test",
		SigningSeed: sha256.Sum256([]byte("restart host: signing key")),
		Coordinate:  "conformance-host", Domain: "acme", ReleaseKey: "conformance-release",
	}
	_, err := rand.Read(cfg.CustodyKey[:])
	require.NoError(t, err)
	h := hostOf(t, ctx, cfg, nil)
	h.running = h.serve(t)
	t.Cleanup(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.running != nil {
			h.running.stop()
			h.running = nil
		}
		service = nil
	})
	return h
}

// hostOf is the host of a configuration, not started: what stands outside it
// (the page's artifact source, the deliverer's release key, the key service,
// the cluster's pods) made from the configuration's values alone, so another
// process handed the same configuration is the same host.
func hostOf(t *testing.T, ctx context.Context, cfg restartConfiguration, pods []restartPod) *restartableHost {
	t.Helper()
	h := &restartableHost{ctx: ctx, cfg: cfg, pods: pods}
	h.pagePayload, h.pageSource = conformancePage(t)
	h.releaseSigner = deliverytest.Signer(t, cfg.ReleaseKey)
	h.custody = productionKeyCustody(t, cfg.CustodyKey[:])
	return h
}

func restartFixturePath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", restartFixtureName+".yaml"))
	require.NoError(t, err)
	return path
}

// restartDependencies starts the store this test's host runs over, a
// database of its own, and answers the context the host is started with.
func restartDependencies(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := conformanceContext(t)
	t.Cleanup(cancel)
	dependencyCtx, stopDependencies := context.WithCancel(context.WithoutCancel(ctx))
	t.Cleanup(stopDependencies)
	deps, err := sdk.WithDependencies(dependencyCtx, sdk.WithExcludedDependencies("cache"), sdk.WithNamingScope("host-production-restart"), sdk.WithTimeout(10*time.Minute), sdk.WithSilence("store"))
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), conformanceDestroyBudget)
		defer cleanupCancel()
		if err := deps.Destroy(cleanupCtx); err != nil {
			t.Errorf("destroy the restart host's dependencies: %v", err)
		}
	})
	return ctx
}

// compose delivers the host's own targets once, as a composition delivers a
// solution to a running host: the desk and the shelf, which the fixture
// installs at Acme. No later start delivers them again.
func (h *restartableHost) compose(t *testing.T) {
	t.Helper()
	p := h.process()
	for _, target := range []string{restartSeededTarget, restartShelf} {
		item := target + ".item"
		deliverSolution(t, h.ctx, p.conn, h.releaseSigner, conformanceSolution{alias: target, generation: 1,
			ceilings: []*authorityv1.WorkScopeV1{wireScope(item, "read", "write")},
			roles: map[string][]*authorityv1.WorkScopeV1{
				domain.AdminRole:    {wireScope(item, "read", "write")},
				domain.UserRole:     {wireScope(item, "read")},
				domain.SolutionRole: {wireScope(item, "read", "write")},
			}})
	}
	require.NoError(t, p.installations.ConvergeAuthority(h.ctx), "the fixture installs its targets once they are delivered")
}

// process is the start serving now.
func (h *restartableHost) process() *restartProcess {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.running
}

// connect is conformance.ProductionCase.Connect: the connection of the start
// serving now in the test's process. Where that process was stopped and
// nothing was started in its place (stopFirst), the host is started again
// here over the same store and configuration, as a rollout brings a replica
// back: the hooks of the cases that follow drive the start in this process.
func (h *restartableHost) connect(t *testing.T) grpc.ClientConnInterface {
	t.Helper()
	if p := h.process(); p != nil {
		return p.conn
	}
	next := h.serve(t)
	h.mu.Lock()
	h.running = next
	h.mu.Unlock()
	return next.conn
}

// stopFirst is conformance.RestartCase.StopFirst: the start serving in the
// test's process is stopped, its listener, the connections its server
// accepted and its store's pools with it, and nothing is started in its
// place. A second process a case started (startReplica) is another
// operating-system process and goes on serving.
//
// The client's connection to the stopped start, the one connect answered, is
// left open and still addressed to the stopped start's port: the suite reads
// the stop off it, and so does this, which holds the stop to having happened
// as the suite does. A call on it is answered Unavailable, what a connection
// whose server is gone answers; a connection closed here would answer
// Canceled, which shows nothing of the server. It is closed when the test
// ends.
//
// What is stopped is a start, not an operating-system process: the first
// runs in the test's process (see the head of this file), which cannot be
// killed under the test. Everything of it that serves or holds the store is
// closed, and the port it listened on is given back.
func (h *restartableHost) stopFirst(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	first := h.running
	h.running = nil
	h.mu.Unlock()
	require.NotNil(t, first, "no start serves in this process to stop")
	conn, closeConn := first.conn, first.closeConn
	first.closeConn = func() {}
	t.Cleanup(closeConn)
	first.stop()
	service = nil
	_, err := authorityv1.NewAuthorityServiceClient(conn).Keys(h.ctx, &authorityv1.KeysRequest{})
	require.Equal(t, codes.Unavailable, status.Code(err), "the first process still answers after it was stopped: %v", err)
	// No call is answered, not Keys alone: the suite asks a SignIn too.
	_, err = sessionv1.NewSessionServiceClient(conn).SignIn(h.ctx, &sessionv1.SignInRequest{FixtureToken: restartSeededToken})
	require.Equal(t, codes.Unavailable, status.Code(err), "the first process still signs a person in after it was stopped: %v", err)
}

// credential is the credential the cluster projects into a pod of service in
// module's namespace. The cluster keeps running it across the host's starts.
func (h *restartableHost) credential(module, service string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	workload := executiontest.Workload{Namespace: module, ServiceAccount: service, Container: "app"}
	for _, pod := range h.pods {
		if pod.Workload == workload {
			return pod.Token
		}
	}
	token := h.running.cluster.Run(workload)
	h.pods = append(h.pods, restartPod{Token: token, Workload: workload})
	return token
}

// restart stops the start that serves and makes another over the same store
// and configuration.
func (h *restartableHost) restart(t *testing.T) {
	t.Helper()
	h.mu.Lock()
	previous := h.running
	h.running = nil
	h.mu.Unlock()
	previous.stop()
	service = nil
	next := h.serve(t)
	h.mu.Lock()
	h.running = next
	h.mu.Unlock()
}

// serve is one start, serving: assembled, then keyed and its servers built as
// accounts' binary does it, and a listener opened.
func (h *restartableHost) serve(t *testing.T) *restartProcess {
	t.Helper()
	p, err := h.assemble(t)
	require.NoError(t, err, "start accounts over its store")
	t.Logf("start %d: the organisation's revision is %d once the fixture is applied", h.starts, p.organizationRevision(t, h.ctx))
	service = p.svc
	// The key service's delivery, handed to the permissions plugin as work.go
	// hands it. Building the servers then opens the Work Context key ring
	// with it and builds the authority core (configurePermissionServerKeys):
	// the path a start of the binary takes, and the only one taken here.
	plugin := permissionsplugin.Default()
	keyed := *plugin
	t.Cleanup(func() { *plugin = keyed })
	plugin.WithEd25519Key(ed25519.NewKeyFromSeed(h.cfg.SigningSeed[:])).WithWorkContextAuthority(h.cfg.Issuer, p.keyID)
	grpcServer, err := NewGrpServer(&Configuration{})
	require.NoError(t, err)
	require.NoError(t, workContextSingleton.configureErr)
	p.core, err = p.svc.AuthorityCore()
	require.NoError(t, err, "building the servers builds the authority core")
	signing, _, err := p.svc.WorkContextSigningKey()
	require.NoError(t, err, "building the servers opens the Work Context key ring")
	t.Logf("start %d: Work Contexts are signed by key %s", h.starts, signing)
	// The first delivery pass of a start, which also runs the core's boot
	// reconciliation, and the fixture's declared installations after it, as
	// the reconciler does at boot.
	p.svc.SetAuthorityInstallStep(canonicalConformanceStep(t, h.ctx, p.svc, p.store))
	require.NoError(t, p.reconcile(h.ctx), "the first delivery pass")
	require.NoError(t, p.installations.ConvergeAuthority(h.ctx), "the fixture's declared installations")
	t.Logf("start %d: the organisation's revision is %d once the core has reconciled", h.starts, p.organizationRevision(t, h.ctx))
	port, closeListener := listenConnect(t, h.ctx, grpcServer)
	p.port = port
	p.closers = append(p.closers, closeListener)
	conn, err := network.NativeGRPC(network.Native(&basev1.Endpoint{Api: "grpc"}, port), nil)
	require.NoError(t, err)
	p.conn = conn
	// The connection is the client's side, and is closed with the start
	// unless a case keeps it to ask a stopped start (stopFirst).
	p.closeConn = func() { _ = conn.Close() }
	p.closers = append(p.closers, func() { p.closeConn() })
	return p
}

// assemble builds one start of accounts over the store, up to its servers
// (serve), and opens no listener.
func (h *restartableHost) assemble(t *testing.T) (_ *restartProcess, err error) {
	t.Helper()
	ctx := h.ctx
	h.mu.Lock()
	h.starts++
	pods := append([]restartPod(nil), h.pods...)
	h.mu.Unlock()
	p := &restartProcess{}
	defer func() {
		if err != nil {
			p.stop()
		}
	}()
	if _, err := codefly.Init(ctx); err != nil {
		return nil, err
	}
	store, err := infra.NewPostgresStore(ctx)
	if err != nil {
		return nil, err
	}
	p.store = store
	p.closers = append(p.closers, store.Close)
	svc, err := business.NewService(store)
	if err != nil {
		return nil, err
	}
	p.svc = svc
	svc.SetWorkContextSealStore(store)
	svc.SetWorkContextKeyCustody(h.custody)
	enforcement, err := business.ParseAuthorityEnforcement(h.cfg.InProcessModules, "", "")
	if err != nil {
		return nil, err
	}
	svc.SetAuthorityEnforcement(enforcement)
	sessionStore := pgauth.NewSessionStore(store)
	svc.SetIdentityResolver(pgauth.NewResolver(store))
	minter := ed25519minter.New(ed25519minter.Config{Issuer: "accounts-restart", Audience: "accounts-restart"}, ed25519.NewKeyFromSeed(h.cfg.SigningSeed[:]), sessionStore)
	p.keyID = minter.KeyID()
	// Empty at every start: nothing a case reads after a restart comes from
	// this list.
	minter.SetRevoker(&memoryRevoker{})
	svc.SetJWTMinter(minter)
	auditEmitter, err := business.NewDurableAuditEmitter(store, store)
	if err != nil {
		return nil, err
	}
	p.closers = append(p.closers, auditEmitter.Close)
	svc.SetAuditEmitter(auditEmitter)
	svc.SetEntitlementChecker(business.NewDefaultEntitlementChecker(store, business.NoPlansSold))
	if err := store.WithControlPlane(ctx, func(ctx context.Context) error {
		return store.SyncAuditEventTypes(ctx, business.AuditEventCatalog())
	}); err != nil {
		return nil, err
	}

	// The selected fixture, applied at every start as work.go applies it.
	validator, err := Package.New(h.cfg.FixturePath)
	if err != nil {
		return nil, err
	}
	svc.SetDevelopmentTokenValidator(validator)
	if p.installations, err = fixtures.SeedWithInstallations(ctx, svc, h.cfg.Fixture); err != nil {
		return nil, fmt.Errorf("apply the fixture: %w", err)
	}

	// The cluster, as it stands: every pod it runs, whichever start saw it
	// scheduled.
	p.cluster = executiontest.New()
	for _, pod := range pods {
		p.cluster.RunWithToken(pod.Token, pod.Workload)
	}
	svc.SetExecutionBinding(p.cluster)

	// Signed delivery: the pinned release key, read from the configuration.
	signer := h.releaseSigner
	verifier := deliverytest.Verifier(t, map[string][]string{h.cfg.ReleaseKey: {h.cfg.Domain}})
	svc.SetSolutionDelivery(verifier, store, conformanceCarrier{})
	svc.SetSolutionDeliveryCoordinate(h.cfg.Coordinate)
	svc.SetAuthorityDocumentVerifier(func(doc, envelope []byte) (string, error) {
		return delivery.Verify(doc, envelope, map[string]crypto.PublicKey{signer.KeyID(): signer.Public()})
	})
	svc.SetModuleEnvelopeStore(store)
	svc.SetAdmissionKeyStore(store)
	svc.SetFrontendArtifactSource(h.pageSource)
	reconciler, err := business.NewSolutionHostBindingReconciler(svc, business.SolutionHostBindingReconcilerConfig{
		Source: business.NewDeliveredSolutionHostBindings(svc), Verifier: verifier, Coordinate: h.cfg.Coordinate, Envelopes: svc,
	})
	if err != nil {
		return nil, err
	}
	svc.SetCompositionReconcile(reconciler.RunOnce)

	p.reconcile = reconciler.RunOnce
	return p, nil
}

// organizationRevision is Acme's authorization revision as the store holds
// it, read on p's own pool.
func (p *restartProcess) organizationRevision(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	var revision int64
	require.NoError(t, p.store.WithControlPlane(ctx, func(ctx context.Context) error {
		return storetx.Tx(ctx).QueryRow(ctx, `SELECT revision FROM public.organization_authorization_revisions WHERE org_id = $1`, fixtureOrganization).Scan(&revision)
	}))
	return revision
}

// listenConnect serves the Connect tier of the package's servers on a
// listener of its own, as serveConnect does, and answers how to close it.
func listenConnect(t *testing.T, ctx context.Context, grpcServer *GrpcServer) (uint16, func()) {
	t.Helper()
	tier, err := NewConnectServer(&Configuration{}, grpcServer)
	require.NoError(t, err)
	mux := http.NewServeMux()
	otel, err := otelconnect.NewInterceptor()
	require.NoError(t, err)
	registerCatalogConnectServices(mux, tier, connect.WithInterceptors(otel,
		connectRefusalInterceptor(), connectAuthInterceptor(func() auth.JWTMinter {
			if service == nil {
				return nil
			}
			return service.JWTMinter()
		}), rateLimitInterceptor(rateLimiter)))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http.Server{Handler: mux, Protocols: unencryptedHTTP2(), ReadHeaderTimeout: 10 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	ran := make(chan error, 1)
	go func() { ran <- server.Serve(listener) }()
	return uint16(listener.Addr().(*net.TCPAddr).Port), func() {
		require.NoError(t, server.Close())
		require.ErrorIs(t, <-ran, http.ErrServerClosed)
	}
}

// secondProcess is conformance.RestartCase.SecondProcess: a second process of
// accounts started over the same store while the first serves
// (host_interface_replica_process_test.go). It answers why the second did not
// start, and nil when it did, which is what it answers on this host: accounts
// holds no single-writer lock, so nothing refuses a second replica. A second
// process that did not come up is a failure of the harness, never reported as
// a refusal: this host has none to report.
func (h *restartableHost) secondProcess(t *testing.T) error {
	t.Helper()
	second := h.startReplica(t)
	defer second.stop()
	_, err := authorityv1.NewAuthorityServiceClient(second.conn).Keys(h.ctx, &authorityv1.KeysRequest{})
	require.NoError(t, err, "the second process serves")
	return nil
}

// singleUse is conformance.RestartCase.SingleUse: a single-use capability
// for the person token signs in, at audience, sealed to Acme's installation
// of it and signed with the key the host signs with now: the ring's current
// key as the serving start follows it, which after a rotation is no longer
// the configured one. The interfaces issue none; the core's replay store, in
// Postgres, is what refuses the second presentation.
func (h *restartableHost) singleUse(ctx context.Context, token, audience string) (string, error) {
	p := h.process()
	session, err := sessionv1.NewSessionServiceClient(p.conn).SignIn(ctx, &sessionv1.SignInRequest{FixtureToken: token})
	if err != nil {
		return "", err
	}
	// Carry exactly the scopes this viewer holds at the audience. A
	// scope-less fixture can exercise replay at Check, but can never
	// exercise an authorized ListResources or a method requiring a scope.
	issued, err := p.core.IssueForPerson(ctx, authority.Person{
		ID: session.GetPersonId(), Organization: fixtureOrganization, SessionID: session.GetSessionId(),
	}, authority.IssueRequest{Audience: audience})
	if err != nil {
		return "", err
	}
	keyID, key, err := p.svc.WorkContextSigningKey()
	if err != nil {
		return "", err
	}
	minter := &workcontext.Authority{Issuer: h.cfg.Issuer, KeyID: keyID, Key: key,
		Revisions: p.core.Revisions(), Seals: p.core.Seals(), MaxTTL: authority.DefaultMaxTTL}
	minted, _, err := minter.Start(ctx, workcontext.StartInput{
		TenantID: fixtureOrganization, OrganizationID: fixtureOrganization,
		OwnerPrincipalID: session.GetPersonId(), OwnerPrincipalKind: "human",
		TaskID: "single-use-" + business.NewIDString(), SessionID: session.GetSessionId(), Audience: audience,
		InstallationID: issued.Context.GetSeal().GetInstallationId(), AuthorityScopes: issued.Context.GetAuthorityScopes(),
		TTL: 5 * time.Minute, ReplayPolicy: workcontext.ReplaySingleUse,
	})
	return minted, err
}

// uninstall is conformance.RestartCase.Uninstall: the installation removed
// by this host's own path, which no caller of the installation interface
// reaches. A solution's installation is uninstalled by the host's operator
// (the core's UninstallAsHost). A module's is not anybody's to uninstall at
// one organisation here: composition installs every module at every
// organisation, and what removes its installations is the module's delivered
// withdrawal, so that is what is delivered, at the generation after the one
// applied.
func (h *restartableHost) uninstall(ctx context.Context, installationID string) error {
	p := h.process()
	all, err := p.core.Installations(ctx, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}, fixtureOrganization)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(inst domain.Installation) bool { return inst.ID == installationID })
	if i < 0 {
		return fmt.Errorf("%s holds no installation %s", fixtureOrganization, installationID)
	}
	composed, err := p.core.Composed(ctx, all[i].Target)
	if err != nil {
		return err
	}
	if composed.Kind == domain.KindSolution {
		return p.core.UninstallAsHost(ctx, fixtureOrganization, installationID)
	}
	return h.withdraw(ctx, p.conn, composed.Name, solutionhost.KindModule, composed.Generation+1)
}

// withdraw delivers the withdrawal of alias, at generation, to the process
// conn reaches, as the CLI delivers one: a signed manifest that lists nothing.
func (h *restartableHost) withdraw(ctx context.Context, conn grpc.ClientConnInterface, alias string, kind solutionhost.Kind, generation uint64) error {
	manifest := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: alias, Alias: alias, Kind: kind,
		Generation: generation, Removed: true,
		Host:    solutionhost.HostTarget{Coordinate: h.cfg.Coordinate, Domain: h.cfg.Domain},
		Release: solutionhost.Release{Publisher: "conformance", Name: alias, Version: "0.1.0"}}
	raw, err := solutionhost.SignedPayload(manifest)
	if err != nil {
		return err
	}
	envelope, err := solutionhost.SignEnvelope(raw, h.releaseSigner)
	if err != nil {
		return err
	}
	_, err = compositionv1.NewCompositionServiceClient(conn).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: raw, Envelope: envelope}, Credential: "delivery:" + alias})
	return err
}

// restartCase is this host's part of conformance.ProductionCase: the restart
// hooks, each acting on the start serving when it is called. viewerToken is
// the suite's ViewerToken, whom SingleUse mints for.
func (h *restartableHost) restartCase(viewerToken string) *conformance.RestartCase {
	return &conformance.RestartCase{
		Uninstall:          h.uninstall,
		WorkloadCredential: h.credential,
		SecondProcess:      h.secondProcess,
		Restart:            h.restart,
		SingleUse: func(ctx context.Context, audience string) (string, error) {
			return h.singleUse(ctx, viewerToken, audience)
		},
	}
}

// hostFixture is the conformance.Fixture fields RunProduction delivers and
// signs in with, for this host. InstallModule acts on the start serving when
// it is called.
func (h *restartableHost) hostFixture() conformance.Fixture {
	signer := h.releaseSigner
	return conformance.Fixture{
		Organization: fixtureOrganization, AdminToken: "dev-alice", ViewerToken: "dev-bob",
		HostCoordinate: h.cfg.Coordinate, HostDomain: h.cfg.Domain,
		SignManifest:       func(doc []byte) ([]byte, error) { return solutionhost.SignEnvelope(doc, signer) },
		SignAuthority:      func(doc []byte) ([]byte, error) { return delivery.Sign(doc, signer.KeyID(), signer.Sign) },
		DeliveryCredential: func(module string) string { return "delivery:" + module },
		PagePayload:        h.pagePayload,
		InstallModule: func(ctx context.Context, module string) error {
			p := h.process()
			return consentModule(ctx, p.svc, p.store, fixtureOrganization, conformanceAlex, module)
		},
	}
}
