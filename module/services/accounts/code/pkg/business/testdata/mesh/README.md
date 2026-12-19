# Accounts authorization at an Istio waypoint

## TL;DR

A stock curl pod sends a bearer to a stock Nginx service that always returns 200. Istio asks Accounts on every matching call. A read credential gets 200, a list-only credential for the same person gets 403, and removing the reader from the team makes the original read credential get 403. This is an opt-in local integration test for one RPC, with a test-only listener and no production routing changes.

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
GOWORK=off go test -count=1 -v -tags meshproof ./pkg/business -run '^Test(AccountsWaypoint|MeshDecision.*|MeshAuthorizerAdmission)$'
```

Delete the disposable cluster after inspection. The test removes its temporary
ServiceEntry. The fixture stays available for inspection until cluster deletion.

## What the evidence establishes

- The test seeds an Accounts installation and a role granted to a team. A real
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
- The waypoint calls Envoy external authorization. The adapter binds a single
  exact host and POST path to a configured audience and method. Authority
  decides using its current state. The adapter strips the bearer before
  forwarding and overwrites a caller-supplied decision ID.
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
A deployment needs an authenticated, waypoint-only transport, trusted
per-destination routing and collection of waypoint and ztunnel logs. The
method check cannot enforce data-dependent row, owner or tenant constraints
inside a handler. This test makes no claim about those, failover or replicas.
