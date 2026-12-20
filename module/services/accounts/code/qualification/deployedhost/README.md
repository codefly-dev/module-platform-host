# Run shared Host conformance against deployed Accounts

## TL;DR

All 210 shared cases passed through Istio sidecars with Accounts running in a local test process. Seven cases also passed against the deployed Accounts image in k3d. Separate waypoint tests exercise a reports RPC and the three datasource methods against an unconditional backend. Keep existing hop protections until the deployed routes demonstrate equivalent behavior.

## Choose the evidence

| Question | Test | What to inspect |
| --- | --- | --- |
| Does Istio enforce an application permission independently of client and handler code? | [Ambient waypoint](../../pkg/business/testdata/mesh/README.md) | One reports arrival and three datasource arrivals, each without credentials and with a matching decision ID. Revocation must stop subsequent calls. A failed audit write also blocks a valid request. |
| Does the complete Host contract work over Istio? | [Shared tests through sidecars](#shared-tests-through-sidecars) | A fresh allow and named policy denial at every new listener, then an unfiltered pass with all seven profiles. |
| Does the deployed Accounts image answer through Istio? | [In-cluster probe](#deployed-accounts) | Seven shared cases, separate datasource refusals, deliberate inbound denials on four RPCs, then recovery. |

The probes overlap. Never add these counts together. Only the waypoint test uses
Accounts as the external authorizer for an application request.

## Fast feedback while developing

Use the [cluster setup](#reproduce-in-a-disposable-cluster) through the Helm
step. From the Host repository root, install both test fixtures once per
disposable cluster. Keep the same dedicated kubeconfig and context.

```bash
test "$(kubectl config current-context)" = "$MESH_PROOF_CONTEXT" || exit 1
case "$MESH_PROOF_CONTEXT" in k3d-authz-*) ;; *) exit 1 ;; esac
pkg=module/services/accounts/code/pkg
kubectl create -f "$pkg/adapters/testdata/istio/namespace.yaml"
kubectl create -f "$pkg/business/testdata/mesh/fixture.yaml"
kubectl -n mesh-proof wait --for=condition=Programmed gateway.gateway.networking.k8s.io/admission --timeout=90s
kubectl -n mesh-proof wait --for=condition=Ready pod/reader pod/reports --timeout=90s
GOMAXPROCS=1 make -j2 test-host-mesh GOTESTFLAGS=-p=1
```

On 2026-12-18, the eight selected checks passed in 2m19s on the
Accounts pins. This was one run on an existing cluster, including
process startup. The live waypoint case took 3.22s. The runner also
checks log rollover. A new denial can displace an older one from the
last 100 entries, so the test requires a fresh timestamped event that
matches both the reader identity and the destination.

The two jobs start independent Accounts processes with separate stores.
One drives the live waypoint. The other runs two seeded Hosts in sequence. Each
has its own store and sidecar route. The mint check runs in
`TestHostComposition` so its extra modules and organizations stay out of
the shared suite. The read binding and grant checks still share a fixture. Run only one
waypoint job at a time because it owns the external authorization endpoint.

| Make target | Scope |
| --- | --- |
| `test-host-mesh-waypoint` | Reports and datasource admission, audit correlation, failed audit writes and log rollover |
| `test-host-mesh-regressions` | Mint transaction counts, isolated read binding and tool visibility |
| `test-host-mesh-mint` | Check transaction counts as the composition grows |
| `test-host-mesh-binding` | Read binding without an earlier grant test |
| `test-host-mesh-grants` | Grant changes followed by the read binding on the same fixture |
| `test-host-mesh-offer` | Review tool visibility without starting a cluster |

Make defaults to pinned dependencies. To select a prepared Go workspace,
add `GOENV=GOWORK="$GOWORK"` with `GOWORK` set to its absolute path.
The [runner](../mesh-focus.sh) requires a pass for every selected case.
These filtered checks cannot certify a Host profile. Keep the full
[sidecar run](#shared-tests-through-sidecars) and `make verify-host` intact.

### Where the time goes

In one workspace run of each mode on 2026-12-18, the same transaction
regression took 12.86s alongside the other focused checks and
128.97s in the full fixture. The full run also included the Apps profile.
The two runs used the workspace revisions below and had different machine
loads. These observations do not predict the speedup from any change.

| Sample | Transactions per delivery | Transactions per credential issuance |
| --- | ---: | ---: |
| Focused fixture | 70 | 4 |
| Full fixture | 508 | 4 |

Adding 13 more modules changed neither count in either run. Before adding
a cache, measure transaction counts by call site and organization.
[Composition](../../pkg/business/composition_installations.go) walks each
organization and [listing targets](../../pkg/business/installations.go)
reads the composed modules for their roles. Check for redundant catalog
reads first. Any reuse must preserve the registry and installation revision
checks. Keep each organization's grants separate and run the revocation,
reinstall and single-use cases against fresh state.

Five tests built the same [initial module fixture](../../pkg/adapters/host_interface_unlisted_module_test.go)
separately. Together they took 567.89s, including setup, restarts and
assertions. Time those phases separately before considering a private
copy of a migrated, empty database for each case. Keep keys, grants,
sessions and the state of spent credentials isolated between cases.

## Deployed Accounts

On 2026-12-19 the workspace builds of Host (`8b824dafc`) and CLI
(base `291c2af8`) passed the sequence on one ARM64 k3d v5.9.0 node,
K3s v1.35.5+k3s1 and Istio 1.32.2. The CLI included local deployment changes.
The probe also checked the three datasource methods described below.
The conformance library was the Accounts pin v0.4.1 with `GOWORK=off`.
PostgreSQL migrations completed. The separate object storage service lacked
S3 credentials and was unhealthy. These cases need no object storage,
frontend or auth gateway.

The [probe](deployed_test.go) checks the complete published sign-in roster
against the embedded dev-admin fixture before any sign-in or policy change.
It selects two fixture identities and passes
the exported Connect descriptor set and a gRPC connection to the shared
`conformance.Run`. There is no client permission evaluator. The
[runner](run.sh) checks for each named pass, including after policy removal.

| Coverage | Shared cases |
| --- | ---: |
| Signing keys and issuer | 1 |
| Fixture sign-in, unknown token and all listed people | 2 |
| Session identity, invalid bearer and display names | 2 |
| Installation inventory for administrator, member, anonymous and foreign organization | 1 |
| Refusal status codes for Issue and Check | 1 |

The probe also calls the deployed datasource discovery, invocation and
receipt lookup RPCs with an invalid SDK Work Context. Accounts must return
`Unauthenticated` for the source credential. While the temporary policy is
active, the same RPCs and Keys must return Istio's `PermissionDenied` and
the proxy must log at least seven fresh denials (Keys and two passes
over the three methods). During a policy change only the preceding
refusal is retryable. An accepted call or unrelated error fails at once.
A fresh connection must then reproduce all three refusals without retries.
After policy removal, require the original Accounts responses again. This tests the boundary on the
actual handlers. It does not demonstrate a successful invocation or
Accounts-driven external authorization on that deployment.

The four inventory assertions belong to one case. The deny and recovery
steps add no cases to the count. The negative control uses the probe's
service account, RPC path and resolved Connect target port. Envoy can log
HTTP 200 for a gRPC denial. We check gRPC `PermissionDenied` and the matched
policy name, never HTTP status alone.

## Reproduce in a disposable cluster

Use Bash, jq, Go, Docker, k3d, Helm, kubectl and a Codefly CLI containing
the local registry, base workload import and target architecture changes.
The runner never starts a cluster. Run the setup from the Host repository
root in a dedicated shell with a fresh kubeconfig. Use only synthetic data.
The local fixture provides sign-in identities to the test pod.

```bash
set -eu
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"
cluster=authz-$(openssl rand -hex 4)
export MESH_PROOF_CONTEXT="k3d-$cluster"
k3d cluster create "$cluster" --api-port 127.0.0.1:random \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false \
  --k3s-arg '--disable=traefik@server:0' --wait
k3d kubeconfig get "$cluster" > "$KUBECONFIG"
chmod 600 "$KUBECONFIG"
test "$(kubectl config current-context)" = "$MESH_PROOF_CONTEXT"
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/standard-install.yaml
for chart in base istiod cni ztunnel; do
  values=()
  case "$chart" in
    istiod) values=(-f module/services/accounts/code/pkg/business/testdata/mesh/istiod-values.yaml) ;;
    cni) values=(--set profile=ambient --set cni.cniBinDir=/var/lib/rancher/k3s/data/cni --set cni.cniConfDir=/var/lib/rancher/k3s/agent/etc/cni/net.d) ;;
  esac
  helm upgrade --install "$chart" "oci://ghcr.io/istio/release/charts/$chart" \
    --version 1.32.2 -n istio-system --create-namespace --wait --timeout 3m "${values[@]}"
done
```

For the [shared tests](#shared-tests-through-sidecars) and waypoint test,
stop setup here. Neither needs a deployed Accounts image. For the in-cluster
probe, continue below.

```bash
kubectl create namespace saas-starter
kubectl label namespace saas-starter istio.io/dataplane-mode=ambient
```

In `workspace.codefly.yaml`, temporarily replace the **local** cluster's
`kubeconfig` entry with `context` set to the exact output of
`kubectl config current-context`. Keep the dedicated environment variable.
Codefly verifies cluster ownership and enables sidecar injection on the
Accounts namespace. The measured RPC path uses sidecars.

```bash
q=module/services/accounts/code/qualification/deployedhost
codefly build service host/store --stand-alone --env local
codefly build service host/accounts --stand-alone --env local
codefly deploy service host/accounts --env local
kubectl -n saas-starter wait --for=condition=Complete jobs \
  -l codefly.dev/bootstrap-service=store --timeout=5m
kubectl -n saas-starter apply -f "$q/strict.yaml"
kubectl -n saas-starter apply -f "$q/probe.yaml"
kubectl -n saas-starter get pods -o 'custom-columns=NAME:.metadata.name,PROXIES:.spec.initContainers[*].name,CONTAINERS:.spec.containers[*].name'
kubectl -n saas-starter get peerauthentication
```

Verify mesh enrollment on every in-cluster hop and namespace-wide STRICT
mTLS before asserting protected transport. If Codefly enabled injection
after some workloads started, roll those workloads under the mesh first.
Accounts refuses the in-cluster HTTP Vault address until the operator
makes this assertion. Leave the workspace default off.

```bash
kubectl -n saas-starter set env deployment/accounts \
  CODEFLY__WORKSPACE_CONFIGURATION__INTERNAL_TRANSPORT__MESH_PROTECTED=true
"$q/run.sh"
```

Run within the probe's 30-minute lifetime. The runner deletes its temporary
policy on exit. After testing, restore the local cluster entry and remove
only the disposable cluster and its dedicated configuration.

```bash
k3d cluster delete "$cluster"
rm -f "$work/kubeconfig"
rmdir "$work"
```

## Limits of the deployed probe

This Host had no configured solution delivery surface. Tests requiring
signed deliveries, active installations, team grants, controlled key rotation
or restarts need a fixture controller for the deployed Host. The full adapter
suite runs separately. The [waypoint test](../../pkg/business/testdata/mesh/README.md)
exercises an Accounts authorization decision, team revocation and correlated
audit with a test listener. This deployed probe does not install that listener
or turn mesh-local denials into Accounts audit events.

## Shared tests through sidecars

On 2026-12-18, all 210 shared cases passed on k3d with Istio 1.32.2.
The Host, Authority and Core worktrees were based on `1ab3a2eef`,
`994297af` and `32186820` respectively, with local changes. We matched
the case names in the verbose Go results to the Authority case registry
and suite definitions. Each shared case counts once, excluding nested
assertions, transport checks and Host-specific tests.

| Shared entry point | Passed |
| --- | ---: |
| Host, including app, audit and notification cases | 127/127 |
| Solution principal, including six registered membership cases | 34/34 |
| Artifact approval | 7/7 |
| Access | 29/29 |
| Production | 13/13 |

The unfiltered Accounts adapters run passed all 702 top-level Go tests
with zero skips in 1h00m07s wall time. It confirmed all seven claimed
profiles, including Apps. The shared suites verified both control calls
on 13 distinct routes, including restarts and a separate replica process.
Across the entire package there were 38 checked routes. These counts
overlap. The full run began before the read-binding fixture was made
independently selectable. Focused runs checked that change both with
and without the preceding grant test. The waypoint test also
passed with the standalone Accounts dependencies and with the workspace
modules. It correlated three Accounts decisions with Istio logs and saw
one new backend arrival per run.

After the cluster setup above, run from the Host repository root. Use a Go
workspace with the matching Accounts, Authority and Core changes for Apps.
Check the resolved modules first. The standalone Accounts pin used for
the deployed probe does not include this Apps contract. Codefly starts
the dependencies. The local container runtime must be able to reach
a host loopback listener at `host.docker.internal`.

```bash
(
  cd module/services/accounts/code
  test "$(kubectl config current-context)" = "$MESH_PROOF_CONTEXT"
  case "$MESH_PROOF_CONTEXT" in k3d-authz-*) ;; *) exit 1 ;; esac
  go env GOWORK
  go list -m github.com/codefly-dev/authority/libraries/conformance/go github.com/codefly-dev/core
  # Omit this creation if the fast checks already created the namespace.
  kubectl create -f pkg/adapters/testdata/istio/namespace.yaml
  CONFORMANCE_REQUIRE_CLAIM=1 GOMAXPROCS=2 go test -v -count=1 \
    -tags hostedapps,meshconformance -timeout 90m ./pkg/adapters
)
```

Use a fresh namespace for initial setup. To repeat in the same disposable
cluster, leave the namespace in place and omit its creation. Preserve the
unfiltered command. A run with `-run` cannot verify a profile claim.

```mermaid
flowchart LR
  Suite[Shared Go client] -->|loopback port forward| Caller[Caller relay]
  Caller --> Out[Outbound Envoy]
  Out -->|STRICT mTLS| In[Destination Envoy]
  In -->|control header| Deny[PermissionDenied]
  In -->|allowed POST| Relay[Destination relay]
  Relay -->|local test listener| Accounts[Accounts Connect]
```

The [dialer](../../pkg/adapters/host_interface_mesh_dial_test.go) creates
a [pair of TCP relays](../../pkg/adapters/testdata/istio/relay.yaml.in)
per listener. Each new connection must pass Keys, then get gRPC
`PermissionDenied` on Keys with the control header. The receiving proxy must
log both upstream delivery and a match for the
[contract-control policy](../../pkg/adapters/testdata/istio/namespace.yaml).
The test fails if the mesh is unavailable. A restarted Host or replica gets
its own route, which remains alive until its connection closes.

The two relays copy bytes. Only the segment between proxies is under
STRICT mesh mTLS. Accounts implements the Host RPCs. Setup, signing, key
rotation, process control and database assertions remain local. This
validates the shared RPC contract across Istio, without claiming every
Host method is protected by a waypoint. After inspection, remove the
disposable cluster with the cleanup commands above.

## When can a client stop using the hop?

Keep each existing control until the replacement passes the same test on
the deployed route. The shared suite still exercises hop behavior. A green
result by itself gives no evidence that removing that behavior is safe.

1. Verify the real route with plain client and handler code. Confirm that
   only the trusted waypoint can reach the backend, including through
   alternate service names and direct Pod addressing. Require denial
   during authorizer failure and when a required audit write fails.
2. Account for the [gateway hop](../../../../auth-gateway/code/gateway_hop.go).
   Preserve the binding between caller, method, audience and credential,
   replay protection for single-use calls, and a trusted way for handlers
   to identify the actor. Test revocation and a second presentation of the
   same single-use credential.
3. Keep downstream delegation within the caller's grant and the target
   binding. A receipt lookup must never authorize another execution.
   Preserve resource ownership and tenant checks where the data is read
   or written. Keep an equivalent enforcement path for runs outside Istio.
4. Run the deployed route again with the duplicate client check absent.
   Require the expected decision IDs in audit, no backend arrival for any
   denied call and a successful allowed call. Remove only the check this
   route demonstrated it can replace.
