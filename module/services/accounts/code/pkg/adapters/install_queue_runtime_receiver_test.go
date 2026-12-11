//go:build !pure

package adapters

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	resourcev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/network"
	"github.com/codefly-dev/core/resources"

	"accounts/fixtures"
	"accounts/internal/deliverytest"
	"accounts/pkg/auth"
	"accounts/pkg/business"
	authorityv1 "accounts/pkg/gen/host/authority/v1"
	compositionv1 "accounts/pkg/gen/host/composition/v1"
	gen "accounts/pkg/gen/saas/accounts/v1"
	"accounts/pkg/infra"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	modulecontract "github.com/codefly-dev/core/contracts/module"
	"github.com/codefly-dev/core/sdk"
	codefly "github.com/codefly-dev/sdk-go"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The receiver is a process of its own, built from the maintained runtime
// module (installReceiverBinary). It starts Serve, uses the real host Check
// transport and has a declared handler. This crossing is additional to the SQL
// fence tests.
//
// Accounts opens the Work Context key ring before it constructs the core and
// passes the ring as the typed verification key source. Exercising that boot
// path here also covers verification of the step credential in the receiver.
func TestCanonicalCombinedInstallQueueThroughRuntime(t *testing.T) {
	binary := installReceiverBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dependencyCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	deps, err := sdk.WithDependencies(dependencyCtx, sdk.WithExcludedDependencies("object-storage", "cache", "vault"), sdk.WithNamingScope("canonical-install-receiver"), sdk.WithTimeout(90*time.Second), sdk.WithSilence("store"))
	require.NoError(t, err)
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		require.NoError(t, deps.Destroy(cleanup))
	}()
	_, err = codefly.Init(ctx)
	require.NoError(t, err)
	store, err := infra.NewPostgresStore(ctx)
	require.NoError(t, err)
	defer store.Close()
	svc, err := business.NewService(store)
	require.NoError(t, err)
	emitter, err := business.NewDurableAuditEmitter(store, store)
	require.NoError(t, err)
	defer emitter.Close()
	svc.SetAuditEmitter(emitter)
	svc.SetEntitlementChecker(business.NewDefaultEntitlementChecker(store, business.NoPlansSold))
	require.NoError(t, store.WithControlPlane(ctx, func(ctx context.Context) error { return store.SyncAuditEventTypes(ctx, business.AuditEventCatalog()) }))
	t.Setenv("DEV_FIXTURE_PATH", conformanceFixturePath(t))
	_, err = fixtures.SeedWithInstallations(ctx, svc, conformanceFixtureName)
	require.NoError(t, err)
	signer := deliverytest.Signer(t, "conformance-release")
	verifier := deliverytest.Verifier(t, map[string][]string{signer.KeyID(): {"acme"}})
	svc.SetSolutionDelivery(verifier, store, conformanceCarrier{})
	svc.SetSolutionDeliveryCoordinate("conformance-host")
	svc.SetAuthorityDocumentVerifier(func(doc, envelope []byte) (string, error) {
		return delivery.Verify(doc, envelope, map[string]crypto.PublicKey{signer.KeyID(): signer.Public()})
	})
	svc.SetModuleEnvelopeStore(store)
	svc.SetAdmissionKeyStore(store)
	reconciler, err := business.NewSolutionHostBindingReconciler(svc, business.SolutionHostBindingReconcilerConfig{Source: business.NewDeliveredSolutionHostBindings(svc), Verifier: verifier, Coordinate: "conformance-host"})
	require.NoError(t, err)
	svc.SetCompositionReconcile(reconciler.RunOnce)
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	// The Work Context key ring, opened before the core as the host's boot
	// opens it (configurePermissionServerKeys): the core signs a step's
	// credential with the ring's current key, and Check verifies it with the
	// keys the ring publishes.
	svc.SetWorkContextSealStore(store)
	custodyKey := make([]byte, 32)
	_, err = rand.Read(custodyKey)
	require.NoError(t, err)
	svc.SetWorkContextKeyCustody(productionKeyCustody(t, custodyKey))
	require.NoError(t, svc.OpenWorkContextKeyring(ctx, "install-test", key))
	require.NoError(t, svc.ConfigureAuthorityCore(ctx, "https://accounts.example.test", "install-test", key))
	pool, err := infra.NewJobWorkerPool(ctx)
	require.NoError(t, err)
	defer pool.Close()
	svc.SetJobOperations(infra.NewPostgresJobStore(pool))
	svc.SetModuleCapabilities(store, infra.NewPostgresJobStore(pool), nil)
	previous, previousToken := service, internalToken
	service = svc
	SetInternalToken("example-install-worker")
	defer func() { service = previous; SetInternalToken(previousToken) }()
	server := grpc.NewServer()
	authorityv1.RegisterAuthorityServiceServer(server, &HostAuthorityServer{})
	// Composition uses the ordinary host adapter; its delivery authentication is
	// the test carrier, while both documents retain real release signatures.
	compositionv1.RegisterCompositionServiceServer(server, HostCompositionSingleton())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	conn, err := network.NativeGRPC(&resourcev1.NetworkInstance{Address: listener.Addr().String(), Access: resources.NewNativeNetworkAccess()}, nil)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	queue := httptest.NewServer(NewInstallationStepHandler(svc))
	defer queue.Close()
	caller := authority.Person{ID: conformanceAlex, Organization: fixtureOrganization}
	core, err := svc.AuthorityCore()
	require.NoError(t, err)
	var edges []modulecontract.EdgeDependency
	for _, principal := range []string{"example-support", "example-records", "example-model", "example-runtime"} {
		deliverModule(t, ctx, conn, signer, conformanceModule{alias: principal, installationRole: "none"})
		edges = append(edges, modulecontract.EdgeDependency{Module: principal, Presence: "required"})
	}
	supportGeneration := uint64(1)
	reused := map[string]business.ModuleInstallationPrerequisite{}
	for _, outcome := range []string{"refuse", "ack", "delayed", "fail", "redelivered", "new-release"} {
		t.Run(outcome, func(t *testing.T) {
			api := &InstallationServer{}
			personContext := stampVerifiedIdentity(ctx, caller.ID, fixtureOrganization, auth.Assurance{})
			// The last two cases install through the public API, over a
			// supporting module whose delivery moved. Nobody revokes a module's
			// installation any more: composition installs every module in every
			// organization, a person's uninstall of one is refused, and a
			// delivered withdrawal is terminal for its binding. What moves a
			// module under a solution's review is its redelivery, which the
			// composition's installation follows.
			moved := outcome == "redelivered" || outcome == "new-release"
			var support *gen.Installation
			var supportRelease string
			redeliverSupport := func(release string) {
				target, err := svc.ResolveInstallationPrincipal(ctx, fixtureOrganization, "example-support")
				require.NoError(t, err)
				var installed *gen.Installation
				if previous, ok := reused[target.TargetID]; ok {
					installed, _, err = svc.GetInstallation(ctx, fixtureOrganization, previous.InstallationID)
				} else {
					installed, _, err = svc.InstallFixtureTarget(ctx, caller.ID, fixtureOrganization, "example-support", "", "")
				}
				require.NoError(t, err)
				_, err = api.UninstallSolution(personContext, &gen.UninstallSolutionRequest{OrgId: fixtureOrganization, InstallationId: installed.Id})
				require.ErrorContains(t, err, "nobody uninstalls it")
				supportGeneration++
				deliverModule(t, ctx, conn, signer, conformanceModule{alias: "example-support", generation: supportGeneration, releaseVersion: release, installationRole: "none"})
				support, _, err = svc.GetInstallation(ctx, fixtureOrganization, installed.Id)
				require.NoError(t, err)
				require.Equal(t, gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE, support.Status, "neither the refused uninstall nor the redelivery retires the module's installation")
				supportRelease = release
				delete(reused, support.TargetId)
			}
			// The review names the moved module as it is delivered now, on the
			// installation composition holds for it.
			requireSupportReviewed := func(review *gen.ReviewedSolutionInstall) {
				t.Helper()
				var seen bool
				for _, module := range review.Modules {
					if module.TargetId != support.TargetId {
						continue
					}
					seen = true
					require.Equal(t, supportGeneration, module.Approval.Generation)
					require.Equal(t, support.Id, module.ReuseInstallationId)
					require.Equal(t, support.Revision, module.Approval.ExpectedRevision)
					if supportRelease != "" {
						require.Contains(t, module.Release, "@"+supportRelease, "the review names the release delivered now")
					}
				}
				require.True(t, seen, "the review names example-support")
			}
			if moved {
				release := ""
				if outcome == "new-release" {
					release = "0.2.0"
				}
				redeliverSupport(release)
			}
			alias := "example-setup-" + outcome
			deliverSolution(t, ctx, conn, signer, conformanceSolution{alias: alias, generation: 1, ceilings: []*authorityv1.WorkScopeV1{wireScope("example.item", "read")}, roles: map[string][]*authorityv1.WorkScopeV1{"admin": {wireScope("example.item", "read")}, "user": {wireScope("example.item", "read")}}, edges: edges})
			target, err := svc.ResolveInstallationPrincipal(ctx, fixtureOrganization, alias)
			require.NoError(t, err)
			review, err := api.ReviewSolutionInstall(personContext, &gen.ReviewSolutionInstallRequest{OrgId: fixtureOrganization, TargetId: target.TargetID})
			require.NoError(t, err)
			require.Len(t, review.Modules, 4)
			if moved {
				requireSupportReviewed(review)
				if outcome == "redelivered" {
					// A review is of the deliveries it read: once the module
					// moves again, the public install refuses it, and the
					// person reviews what is delivered now.
					redeliverSupport("")
					_, err = api.InstallReviewedSolution(personContext, &gen.InstallReviewedSolutionRequest{OrgId: fixtureOrganization, Review: review})
					require.ErrorContains(t, err, "review changed")
					review, err = api.ReviewSolutionInstall(personContext, &gen.ReviewSolutionInstallRequest{OrgId: fixtureOrganization, TargetId: target.TargetID})
					require.NoError(t, err)
					requireSupportReviewed(review)
					// Hold each approval coordinate independently with all other
					// fields taken from the fresh review.
					for _, field := range []string{"generation", "revision"} {
						stale := proto.CloneOf(review)
						for _, m := range stale.Modules {
							if m.TargetId == support.TargetId {
								if field == "generation" {
									m.Approval.Generation--
								} else {
									m.Approval.ExpectedRevision--
								}
							}
						}
						_, err = api.InstallReviewedSolution(personContext, &gen.InstallReviewedSolutionRequest{OrgId: fixtureOrganization, Review: stale})
						require.ErrorContains(t, err, "review changed", field)
					}
				}
			}
			// The generated JSON shape is the manual API request, including
			// uint64 approvals and the unchanged module scope string.
			wire, err := protojson.Marshal(&gen.InstallReviewedSolutionRequest{OrgId: fixtureOrganization, Review: review})
			require.NoError(t, err)
			decoded := &gen.InstallReviewedSolutionRequest{}
			require.NoError(t, protojson.Unmarshal(wire, decoded))
			review = decoded.Review
			active, err := svc.ListInstallations(ctx, &gen.ListInstallationsRequest{OrgId: fixtureOrganization, Status: gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE, PageSize: 100})
			require.NoError(t, err)
			require.Empty(t, active.NextPageToken, "the fixture fits on one page")
			activeByTarget := make(map[string]*gen.Installation)
			for _, item := range active.Installations {
				inst := item.GetInstallation()
				activeByTarget[inst.TargetId] = inst
			}
			for _, module := range review.Modules {
				expected := activeByTarget[module.TargetId]
				require.NotNil(t, expected, "active module installation for %s", module.TargetId)
				require.Equal(t, expected.Id, module.ReuseInstallationId)
				require.Equal(t, expected.Revision, module.Approval.ExpectedRevision)
				previous, witnessed := reused[module.TargetId]
				if witnessed {
					require.Equal(t, previous.InstallationID, module.ReuseInstallationId)
					require.Equal(t, previous.Revision, module.Approval.ExpectedRevision)
				}
			}
			receiverOutcome := outcome
			if outcome == "delayed" || moved {
				receiverOutcome = "ack"
			}
			receiver, record := startCanonicalReceiver(t, binary, review.Approval.TargetId, listener.Addr().String(), receiverOutcome)
			type result struct {
				inst domain.Installation
				err  error
			}
			resultCh := make(chan result, 1)
			go func() {
				if !moved {
					inst, err := svc.InstallReviewedSolution(ctx, caller, fixtureOrganization, review, business.InstallAccess{})
					resultCh <- result{inst.Installation, err}
					return
				}
				_, installErr := api.InstallReviewedSolution(personContext, decoded)
				rows, readErr := core.Installations(ctx, caller, fixtureOrganization)
				for _, inst := range rows {
					if inst.Target == alias {
						resultCh <- result{inst, installErr}
						return
					}
				}
				resultCh <- result{err: fmt.Errorf("public install: %v; canonical read: %v", installErr, readErr)}
			}()
			var claim canonicalProcessClaim
			deadline := time.Now().Add(25 * time.Second)
			for {
				status, body := callCanonicalQueue(t, queue.URL, "claim", map[string]any{"worker": "example-process"})
				if status == 200 {
					require.NoError(t, json.Unmarshal(body, &claim))
					break
				}
				require.Equal(t, 204, status, string(body))
				select {
				case result := <-resultCh:
					t.Fatalf("installation ended before queue claim: %v", result.err)
				default:
				}
				require.True(t, time.Now().Before(deadline), "no setup job claimed")
				time.Sleep(25 * time.Millisecond)
			}
			var strict map[string]any
			require.NoError(t, json.Unmarshal(claim.Installation, &strict))
			require.Len(t, strict, 3)
			var timedOut *result
			if outcome == "delayed" {
				ended := <-resultCh
				require.Error(t, ended.err)
				require.Equal(t, domain.Pending, ended.inst.Status)
				timedOut = &ended
			}
			status, reason := deliverCanonicalClaim(t, receiver, claim)
			expected := map[string]int{"ack": 204, "delayed": 204, "refuse": 409, "fail": 503, "redelivered": 204, "new-release": 204}[outcome]
			require.Equal(t, expected, status, reason)
			if outcome == "ack" || moved {
				again, _ := deliverCanonicalClaim(t, receiver, claim)
				require.Equal(t, 204, again)
			}
			finished, body := callCanonicalQueue(t, queue.URL, "finish", map[string]any{"job_id": claim.JobID, "worker": claim.Worker, "lease_token": claim.Lease, "attempt": claim.Attempt, "status": status, "reason": reason})
			require.Equal(t, 204, finished, string(body))
			var done result
			if timedOut != nil {
				done = *timedOut
			} else {
				done = <-resultCh
			}
			if outcome == "ack" || moved {
				require.NoError(t, done.err)
				require.Equal(t, domain.Active, done.inst.Status)
			} else {
				require.Error(t, done.err)
				require.Equal(t, domain.Pending, done.inst.Status)
			}
			plan, err := store.SolutionInstallationPlan(ctx, fixtureOrganization, done.inst.ID)
			require.NoError(t, err)
			require.Len(t, plan.Dependencies, 4)
			for _, dependency := range plan.Dependencies {
				require.True(t, dependency.NoStandingAuthority)
				require.Empty(t, dependency.RoleID)
				if previous, ok := reused[dependency.TargetID]; ok {
					require.Equal(t, previous, dependency, "reuse preserves each separate consent receipt and revision")
				}
				reused[dependency.TargetID] = dependency
			}
			require.Equal(t, review.Approval.OperationId, done.inst.Consent.OperationID)
			recorded, err := os.ReadFile(record)
			require.NoError(t, err)
			require.Len(t, strings.Split(strings.TrimSpace(string(recorded)), "\n"), 1, "ACK redelivery must verify afresh without invoking handler again")
			if outcome == "delayed" {
				read, _, err := svc.GetInstallation(ctx, fixtureOrganization, done.inst.ID)
				require.NoError(t, err)
				require.Equal(t, "succeeded", read.SetupState)
				require.Contains(t, read.SetupMessage, "Continue")
				require.Equal(t, gen.InstallationStatus_INSTALLATION_STATUS_PENDING, read.Status, "late ACK alone never activates")
				resumed, err := svc.InstallReviewedSolution(ctx, caller, fixtureOrganization, review, business.InstallAccess{})
				require.NoError(t, err)
				require.Equal(t, domain.Active, resumed.Status)
				require.Equal(t, done.inst.Consent, resumed.Consent)
				done = result{resumed.Installation, nil}
			} else if outcome != "ack" && !moved {
				// The current administrator resumes the SAME review. Neither a
				// worker nor a successful job impersonates the approving user.
				recovered, _ := startCanonicalReceiver(t, binary, review.Approval.TargetId, listener.Addr().String(), "ack")
				go func() {
					inst, err := svc.InstallReviewedSolution(ctx, caller, fixtureOrganization, review, business.InstallAccess{})
					resultCh <- result{inst.Installation, err}
				}()
				var retry canonicalProcessClaim
				deadline = time.Now().Add(25 * time.Second)
				for {
					status, body := callCanonicalQueue(t, queue.URL, "claim", map[string]any{"worker": "example-process"})
					if status == 200 {
						require.NoError(t, json.Unmarshal(body, &retry))
						break
					}
					require.Equal(t, 204, status, string(body))
					select {
					case ended := <-resultCh:
						t.Fatalf("continuation ended before delivery: %v", ended.err)
					default:
					}
					require.True(t, time.Now().Before(deadline))
					time.Sleep(25 * time.Millisecond)
				}
				require.JSONEq(t, string(claim.Installation), string(retry.Installation), "retry preserves exact canonical ID/org/revision")
				code, reason := deliverCanonicalClaim(t, recovered, retry)
				require.Equal(t, 204, code, reason)
				code, body := callCanonicalQueue(t, queue.URL, "finish", map[string]any{"job_id": retry.JobID, "worker": retry.Worker, "lease_token": retry.Lease, "attempt": retry.Attempt, "status": code})
				require.Equal(t, 204, code, string(body))
				resumed := <-resultCh
				require.NoError(t, resumed.err)
				require.Equal(t, domain.Active, resumed.inst.Status)
				require.Equal(t, done.inst.Consent, resumed.inst.Consent)
				require.Equal(t, done.inst.Revision, resumed.inst.Revision)
				done = resumed
			}
			replayed, err := svc.InstallReviewedSolution(ctx, caller, fixtureOrganization, review, business.InstallAccess{})
			require.NoError(t, err)
			require.Equal(t, done.inst, replayed.Installation)
			projection, err := api.InstallReviewedSolution(personContext, decoded)
			require.NoError(t, err)
			require.Equal(t, done.inst.ID, projection.Id)
			require.Equal(t, gen.InstallationStatus_INSTALLATION_STATUS_ACTIVE, projection.Status)
			quiet, body := callCanonicalQueue(t, queue.URL, "claim", map[string]any{"worker": "example-process"})
			require.Equal(t, 204, quiet, string(body))
			if outcome == "ack" || moved {
				after, _ := deliverCanonicalClaim(t, receiver, claim)
				require.Equal(t, 503, after, "active credentials cannot replay cached setup ACK")
				require.NoError(t, core.Uninstall(ctx, caller, fixtureOrganization, done.inst.ID))
				for _, dependency := range plan.Dependencies {
					current, err := store.ModuleInstallationPrerequisite(ctx, fixtureOrganization, dependency.InstallationID, dependency.EnvelopeRevision)
					require.NoError(t, err, "uninstall keeps each shared module")
					require.Equal(t, dependency, current)
				}
			}
		})
	}
}

type canonicalProcessClaim struct {
	JobID        string          `json:"job_id"`
	Worker       string          `json:"worker"`
	Lease        string          `json:"lease_token"`
	Attempt      uint32          `json:"attempt"`
	Token        string          `json:"work_context"`
	Installation json.RawMessage `json:"installation"`
}

func callCanonicalQueue(t *testing.T, base, method string, value any) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(value)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, base+InstallationStepPath+method, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Codefly-Internal-Token", "example-install-worker")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, err = buf.ReadFrom(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, buf.Bytes()
}
func deliverCanonicalClaim(t *testing.T, base string, claim canonicalProcessClaim) (int, string) {
	t.Helper()
	var step business.InstallationStep
	require.NoError(t, json.Unmarshal(claim.Installation, &step))
	req, err := http.NewRequest(http.MethodPost, base+"/_codefly/installations", bytes.NewReader(claim.Installation))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-codefly-work-context", claim.Token)
	req.Header.Set("x-codefly-installation-id", step.InstallationID)
	req.Header.Set("x-codefly-installation-revision", strconv.FormatUint(step.Revision, 10))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var refusal struct {
		Reason string `json:"reason"`
	}
	if resp.StatusCode == 409 {
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
	}
	return resp.StatusCode, refusal.Reason
}

// installReceiverEnv names a receiver binary built elsewhere, which is then
// used as it is: how a change to the runtime is tried against this host before
// it is released. Unset, the test builds the receiver itself.
const installReceiverEnv = "INSTALL_RECEIVER_BINARY"

// installReceiverBinary is the receiver the test starts: the program in
// testdata/install-receiver, a solution with one install step on the solution
// runtime that directory's go.mod pins, built into a directory of the test's.
// The build reads the module's own go.mod and go.sum and nothing of accounts',
// and a build that fails fails the test: the crossing is not left out.
func installReceiverBinary(t *testing.T) string {
	t.Helper()
	if binary := os.Getenv(installReceiverEnv); binary != "" {
		t.Logf("the receiver is %s, named by %s", binary, installReceiverEnv)
		return binary
	}
	source, err := filepath.Abs(filepath.Join("testdata", "install-receiver"))
	require.NoError(t, err)
	binary := filepath.Join(t.TempDir(), "install-receiver")
	build := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".")
	build.Dir = source
	// The module is built as itself: no workspace, and none of the flags a
	// run of accounts' tests was given.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GOFLAGS=") && !strings.HasPrefix(entry, "GOWORK=") {
			build.Env = append(build.Env, entry)
		}
	}
	build.Env = append(build.Env, "GOWORK=off")
	output, err := build.CombinedOutput()
	require.NoErrorf(t, err, "build the receiver from %s:\n%s", source, output)
	return binary
}

func startCanonicalReceiver(t *testing.T, binary, principal, authorityAddr, outcome string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	token, record := filepath.Join(dir, "token"), filepath.Join(dir, "installations.jsonl")
	require.NoError(t, os.WriteFile(token, []byte("example-workload-credential"), 0600))
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := free.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	require.NoError(t, free.Close())
	cmd := exec.Command(binary)
	cmd.Env = append(os.Environ(), "SOLUTION_ID="+principal, "INSTALL_RECEIVER_LOG="+record, "INSTALL_RECEIVER_OUTCOME="+outcome,
		"CODEFLY__MODULE=receiver", "CODEFLY__SERVICE=backend", "CODEFLY__ENVIRONMENT=local", "CODEFLY__ENDPOINT__RECEIVER__BACKEND__HTTP__HTTP="+addr, "PORT="+port,
		"CODEFLY__WORKSPACE_CONFIGURATION__AUTHORITY__ENDPOINT=grpc://"+authorityAddr, "CODEFLY__WORKLOAD_TOKEN_FILE="+token, "CODEFLY__CONTRACT_PROFILE=local", "ASSETS_DIR="+dir)
	log, err := os.Create(filepath.Join(dir, "receiver.log"))
	require.NoError(t, err)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = log.Close()
		// What the receiver said is the only account of an answer the test
		// did not expect, and its directory goes with the test.
		if said, err := os.ReadFile(log.Name()); err == nil && t.Failed() {
			t.Logf("the %s receiver said:\n%s", outcome, said)
		}
	})
	base := "http://" + addr
	for i := 0; i < 100; i++ {
		resp, err := http.Get(base + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return base, record
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("receiver %s did not start; log %s", outcome, log.Name())
	return "", ""
}
