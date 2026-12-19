# Accounts authorization at an Istio waypoint

## TL;DR

A stock curl pod sends a bearer to a stock Nginx service that always returns 200. Istio asks Accounts on every matching call. A read credential gets 200, a list-only credential for the same person gets 403, and removing the reader from the team makes the original read credential get 403. A second test uses all three published datasource RPC paths and the SDK Work Context header. Both tests use a local Accounts listener and leave production routing unchanged.

## Run the Accounts checks without a cluster

From the Accounts Go module, run the database tests with Codefly, PostgreSQL
and Vault available.

```sh
GOWORK=off go test -count=1 -v ./pkg/business -run '^TestMesh(AuthorizerAdmission|DecisionAudit|DecisionRequiresAudit)$'
```

These tests call the Envoy adapter and Accounts directly. They check route and
credential handling, removal of the bearer, trusted decision IDs, revocation,
and refusal when the audit write fails. The live test below also verifies
which requests reach the backend.

### Check the boundary at the real datasource handler

Run these checks without a cluster. The fixture creates a source with one
declared operation in PostgreSQL and grants the person access to it.

```sh
GOWORK=off go test -tags meshproof -count=1 -v ./pkg/business -run '^TestMesh(DecisionIDCannotAuthenticateDatasourceRead|OrdinaryModuleConsentDoesNotGrantPersonAccess|VerifiedDatasourceReadStillRequiresSourceAccess)$'
```

- **Direct Connect request.** The method check admits a signed solution
  child credential. The Connect interceptor rejects the decision ID alone
  and the credential with or without that ID. The solution is installed in
  `authority_core_installations`. The interceptor checks its seal against
  `installations`, where the person has no corresponding installation.
- **Ordinary module.** The administrator installs a module with a source
  binding. Accounts recognizes the installation. Neither the module nor
  the datasource target declares a role for the person, so Authority
  refuses to issue a personal credential through that binding.
- **In-process read.** After the audit commit, the test passes the verified
  identity of a single solution hop directly to the real
  `ListSourceOperations` handler, below the transport interceptor. The
  handler enforces the tenant and source, then checks the person's live
  access. Removing the source grant after admission must stop the read.
  A failed audit commit or a revoked solution role withholds the identity.

The in-process test constructs the request context inside the test binary.
No HTTP header carries that identity. A successful read through Istio and
the real handler still requires an authenticated handoff that preserves
delegation, replay and session constraints. Keep service checks in place.

## Reproduce with Istio

Use a disposable single-server k3d cluster with a loopback Kubernetes API,
Gateway API 1.5.1 and Istio 1.32.2 ambient. The test never creates a cluster. See the [cluster setup](../../../../qualification/deployedhost/README.md#reproduce-in-a-disposable-cluster) through the Helm installation step.
Use the Accounts test environment with PostgreSQL and Vault available through
Codefly. The container network must reach a host loopback listener through
`host.docker.internal`. The test uses synthetic data only.

From the Accounts Go module, select the disposable k3d context in a dedicated
kubeconfig. Its name must start with `k3d-authz-`. Install istiod with
`pkg/business/testdata/mesh/istiod-values.yaml` as Helm values. Install the
ambient CNI with the binary and configuration directories used by that
cluster's container runtime, then ztunnel. Wait for them to become ready.

```sh
export MESH_PROOF_CONTEXT="$(kubectl config current-context)"
case "$MESH_PROOF_CONTEXT" in k3d-authz-*) ;; *) exit 1 ;; esac
kubectl create -f pkg/business/testdata/mesh/fixture.yaml
kubectl -n mesh-proof wait --for=condition=Programmed gateway.gateway.networking.k8s.io/admission --timeout=90s
kubectl -n mesh-proof wait --for=condition=Ready pod/reader pod/reports --timeout=90s
GOWORK=off go test -count=1 -v -tags meshproof ./pkg/business -run '^Test(AccountsWaypoint|DatasourceWaypoint|MeshDecision.*|MeshAuthorizerAdmission)$'
```

Delete the disposable cluster after inspection. The test removes its temporary
ServiceEntry. The fixture stays available for inspection until cluster deletion.

## What the evidence establishes

- The reports test seeds an Accounts installation and a role granted to a team. A real
  Accounts membership change invalidates the signed Work Context. No policy,
  client, or backend is edited between the two requests. Missing, malformed
  and ambiguous credentials are refused. Before revocation, the test forces
  a write error only on an admitted mesh decision. It requires exactly one
  failed attempt, HTTP 403 and no committed admission. Restoring the writer
  lets the identical request through. Only one request reaches Nginx across
  the entire sequence.
- Both credentials are issued for the same person and audience, scoped to
  the installed solution's principal. The team grants both actions. The
  delivered method requires read, so a credential restricted to list must
  be refused even while the team membership is current. The test matches
  the allow, wrong-scope refusal and post-removal refusal to three separate
  waypoint log entries by their Accounts decision IDs.
- The datasource test checks the registered method set against the three
  expected paths. It uses a real installation and child credentials. A
  read-only credential permits discovery and receipt lookup and fails on
  invocation. A credential with invoke permission succeeds. Removing the
  role must immediately block all three paths. All seven decisions must match by ID and outcome
  across Accounts audit and the waypoint log. Nginx must receive exactly the three authorized calls.
- The waypoint calls Envoy external authorization. The adapter binds an
  exact host and allowed POST paths to a configured audience. It rejects
  requests carrying both credentials. It strips both authentication headers
  before forwarding to the probe and overwrites a caller-supplied decision ID.
- Accounts commits `saas.authority.mesh_decision` before allowing a request.
  Only verified principals can be attributed to an organization. A credential
  refused before tenant verification produces a platform record. The waypoint
  logs the decision ID from external authorization metadata. The test joins
  those records and counts actual backend arrivals.
- Routing refusals and provider outages appear in waypoint logs. Direct Pod
  traffic is rejected by ztunnel. These requests may never reach Accounts.
  Accounts audit covers its decisions, not all network activity.

## Deployment boundary

The fixture serves the adapter in the Accounts test process over local gRPC.
Nginx only records arrivals. The real datasource handler still needs the
verified Work Context to enforce source and delegation constraints. Do
not direct stripped requests to that handler or remove the handler checks.
A deployment needs an authenticated, waypoint-only transport, trusted
per-destination routing and collection of waypoint and ztunnel logs. The
method check cannot enforce data-dependent row, owner or tenant constraints
inside a handler. This test makes no claim about those, failover or replicas.
