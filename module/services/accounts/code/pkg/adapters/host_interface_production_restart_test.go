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
// What a start is not. It is not another operating-system process: the
// package's servers are package-level values (service, workContextSingleton),
// reconfigured by a start rather than made again, and accounts' binary is not
// what runs (work.go's wiring is mirrored here, as it is in
// runHostInterfaceFixture). Two things stand outside the host and outlive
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
	// Issuer and KeyID name the Work Context signing key; WorkContextSeed is
	// its Ed25519 seed, as the permissions plugin's configuration holds it.
	Issuer, KeyID   string
	WorkContextSeed [ed25519.SeedSize]byte
	// SessionSeed is the access-token signing key's seed.
	SessionSeed [ed25519.SeedSize]byte
	// Coordinate and Domain are this host's delivery coordinate and the
	// ownership domain its pinned release key (ReleaseKey) signs for.
	Coordinate, Domain, ReleaseKey string
}

// restartPod is one workload the cluster runs: the token projected into it.
type restartPod struct {
	token    string
	workload executiontest.Workload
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
	h := &restartableHost{ctx: ctx, cfg: restartConfiguration{
		Fixture: restartFixtureName, FixturePath: path,
		Issuer: "https://accounts.restart.test", KeyID: "restart-1",
		WorkContextSeed: sha256.Sum256([]byte("restart host: work context key")),
		SessionSeed:     sha256.Sum256([]byte("restart host: session key")),
		Coordinate:      "conformance-host", Domain: "acme", ReleaseKey: "conformance-release",
	}}
	h.pagePayload, h.pageSource = conformancePage(t)
	h.releaseSigner = deliverytest.Signer(t, h.cfg.ReleaseKey)
	h.custody = productionKeyCustody(t)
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
// serving now.
func (h *restartableHost) connect(*testing.T) grpc.ClientConnInterface { return h.process().conn }

// credential is the credential the cluster projects into a pod of service in
// module's namespace. The cluster keeps running it across the host's starts.
func (h *restartableHost) credential(module, service string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	workload := executiontest.Workload{Namespace: module, ServiceAccount: service, Container: "app"}
	for _, pod := range h.pods {
		if pod.workload == workload {
			return pod.token
		}
	}
	token := h.running.cluster.Run(workload)
	h.pods = append(h.pods, restartPod{token: token, workload: workload})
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

// serve is one start, serving: assembled, then the package's servers
// configured for it and a listener opened.
func (h *restartableHost) serve(t *testing.T) *restartProcess {
	t.Helper()
	p, err := h.assemble(t)
	require.NoError(t, err, "start accounts over its store")
	t.Logf("start %d: the organisation's revision is %d once the fixture is applied", h.starts, p.organizationRevision(t, h.ctx))
	service = p.svc
	grpcServer, err := NewGrpServer(&Configuration{})
	require.NoError(t, err)
	key := ed25519.NewKeyFromSeed(h.cfg.WorkContextSeed[:])
	authorityStore, _ := p.svc.Store().(business.WorkContextAuthorityStore)
	workContextSingleton.Configure(WorkContextAuthorityConfiguration{
		Issuer: h.cfg.Issuer, KeyID: h.cfg.KeyID, PrivateKey: key, Authority: authorityStore, Seals: p.svc, Keys: p.svc,
	})
	require.NoError(t, workContextSingleton.configureErr)
	require.NoError(t, h.decide(t, p), "start accounts over its store")
	t.Logf("start %d: the organisation's revision is %d once the core has reconciled", h.starts, p.organizationRevision(t, h.ctx))
	port, closeListener := listenConnect(t, h.ctx, grpcServer)
	p.closers = append(p.closers, closeListener)
	conn, err := network.NativeGRPC(network.Native(&basev1.Endpoint{Api: "grpc"}, port), nil)
	require.NoError(t, err)
	p.conn = conn
	p.closers = append(p.closers, func() { _ = conn.Close() })
	return p
}

// assemble builds one start of accounts over the store, up to its authority
// core (decide), and opens no listener. It
// touches no package-level value, so a second one can be assembled beside the
// start that serves.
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
	sessionStore := pgauth.NewSessionStore(store)
	svc.SetIdentityResolver(pgauth.NewResolver(store))
	minter := ed25519minter.New(ed25519minter.Config{Issuer: "accounts-restart", Audience: "accounts-restart"}, ed25519.NewKeyFromSeed(h.cfg.SessionSeed[:]), sessionStore)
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
		p.cluster.RunWithToken(pod.token, pod.workload)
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

// decide builds the start's authority core, signing with the configured key,
// runs its boot reconciliation and the first delivery pass of a start, and
// performs the fixture's declared installations after it, as the reconciler
// does at boot. It follows the package's servers being built: building them
// configures the core from the permissions plugin (configurePermissionServerKeys),
// which this harness does not load.
func (h *restartableHost) decide(t *testing.T, p *restartProcess) (err error) {
	t.Helper()
	ctx := h.ctx
	key := ed25519.NewKeyFromSeed(h.cfg.WorkContextSeed[:])
	if err := p.svc.ConfigureAuthorityCore(ctx, h.cfg.Issuer, h.cfg.KeyID, key); err != nil {
		return fmt.Errorf("configure the authority core: %w", err)
	}
	if p.core, err = p.svc.AuthorityCore(); err != nil {
		return err
	}
	p.svc.SetAuthorityInstallStep(canonicalConformanceStep(t, ctx, p.svc, p.store))
	if err := p.reconcile(ctx); err != nil {
		return fmt.Errorf("the first delivery pass: %w", err)
	}
	if err := p.installations.ConvergeAuthority(ctx); err != nil {
		return fmt.Errorf("the fixture's declared installations: %w", err)
	}
	return nil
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

// secondProcess is conformance.RestartCase.SecondProcess: a second start of
// accounts assembled over the same store while the first serves. It answers
// why the second did not start, and nil when it did.
func (h *restartableHost) secondProcess(t *testing.T) error {
	t.Helper()
	second, err := h.assemble(t)
	if err != nil {
		return err
	}
	defer second.stop()
	return h.decide(t, second)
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
	all, err := p.core.Installations(ctx, authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}, fixtureOrganization)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(all, func(inst domain.Installation) bool { return inst.Target == audience && inst.Status == domain.Active })
	if i < 0 {
		return "", fmt.Errorf("%s is not installed active at %s", audience, fixtureOrganization)
	}
	installation := all[i].ID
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
		InstallationID: installation, TTL: 5 * time.Minute, ReplayPolicy: workcontext.ReplaySingleUse,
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
	manifest := &solutionhost.ModuleManifest{Schema: solutionhost.SchemaModuleManifestV1, Binding: composed.Name, Alias: composed.Name, Kind: solutionhost.KindModule,
		Generation: composed.Generation + 1, Removed: true,
		Host:    solutionhost.HostTarget{Coordinate: h.cfg.Coordinate, Domain: h.cfg.Domain},
		Release: solutionhost.Release{Publisher: "conformance", Name: composed.Name, Version: "0.1.0"}}
	raw, err := solutionhost.SignedPayload(manifest)
	if err != nil {
		return err
	}
	envelope, err := solutionhost.SignEnvelope(raw, h.releaseSigner)
	if err != nil {
		return err
	}
	_, err = compositionv1.NewCompositionServiceClient(p.conn).ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: raw, Envelope: envelope}, Credential: "delivery:" + composed.Name})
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
