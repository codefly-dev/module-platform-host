# Generated REST and OpenAPI surface

Status: active (`saas.rest.surface.v1`).

REST is an explicit public-edge projection of the protobuf contract. An RPC is
REST-enabled only when it has a `google.api.http` annotation and its generated
method policy is `EXPOSURE_PUBLIC` or `EXPOSURE_AUTHENTICATED`. Internal RPCs
must not have HTTP annotations and remain available through generated gRPC and
Connect clients.

The installation contract also declares `POST
/v1/installations/{installation_id}:narrow` for organisation administrators. It
accepts `org_id`, `installation_id` and JSON `scope`, logs the narrowing before
commit, increments revision and cancels only that installation's organisation's
work. `POST /v1/installations` accepts optional JSON `scope` bounded by the
module ceiling. The complete regeneration includes these additions and the callable-source routes below.

## Current surface

The accounts projection contains 175 descriptor routes across 30 services,
counted from `generated/rest-surface.json`:

- 19 public routes and 156 authenticated routes;
- 148 OpenAPI paths and 175 operations;
- zero internal RPCs;
- the explicit non-protobuf extensions loaded by auth-gateway: the billing
  and Resend email webhooks, the two GitHub
  delivery receivers, the public status surface, the subscriptions stream,
  checkout, free-plan, portal, the four OAuth 2 authorization-server routes
  (metadata, authorize validation, authorize grant, token), and the OpenID
  Connect back-channel logout receiver.

Descriptor routes and extensions remain separate so an extension can never be
mistaken for a protobuf procedure or inherit policy by path similarity. The
extension list is deliberately not counted here, nor added to the descriptor
count for a total: nothing enforces either number, and two changes that each add
a route and each bump the same figure merge cleanly into a total that is
silently wrong. The file named below is the inventory.

The extension count is the one number here a test holds:
`TestGeneratedRESTSurfaceAndExtensions` in `auth-gateway/code/routing_rest.go`'s
test file pins the loaded extension set by method+path, so it cannot change
without that assertion changing. The totals on this page are derived from it by
hand and nothing reads them — which is why the extension count sat at "seven"
from the day `/v1/subscriptions/stream` landed until it was corrected here. Read
the pinned set, not this paragraph, when the answer has to be right.

The source-declaration routes share
`/v1/organizations/{org_id}/datasources/{source_id}/operations`: POST replaces the
set as an organization administrator, and GET lists it under the viewer's current
source-boundary read permission. Both require membership and enforce personal
source ownership. They are descriptor routes; the explicit extension set is
unchanged.

POST `/v1/organizations/{org_id}/datasources/{source_id}/operations/{operation}:invoke`
calls the declaration. GET `/v1/datasource-operation-receipts/{effect_id}` recovers
its receipt using the verified identity's organization. Both use the Connect
implementation through the existing REST transcoder, including the same receipt
wrapper, source-boundary gate, and personal ownership ceiling. Effect identity
may be supplied in the body or `X-Codefly-Effect-Id`; conflicting carriers are
refused. The REST header matcher also forwards the Work Context without granting
it trust. See [CALLABLE_SOURCES.md](./CALLABLE_SOURCES.md) for the wire contract.

## Sources and generated artifacts

| Path | Role |
| --- | --- |
| `services/accounts/proto/saas/accounts/v1/*.proto` | Per-method REST opt-in and policy source. |
| `services/accounts/generated/service-catalog.json` | Validated descriptor and HTTP-binding inventory. |
| `services/accounts/generated/gateway-routes.json` | Public-edge route and ownership projection. |
| `services/accounts/code/pkg/adapters/rest_bindings.yaml` | Strict service-to-generated/plugin implementation binding. |
| `services/accounts/generated/rest-surface.json` | Typed target-neutral REST catalog. |
| `services/accounts/code/pkg/adapters/rest_registration_catalog_gen.go` | Accounts registration and exact/template allowlist. |
| `services/auth-gateway/code/routing_rest_catalog_gen.go` | Auth-gateway descriptor REST inventory. |
| `services/auth-gateway/routing/rest/host/accounts/non-protobuf-extensions.rest.codefly.yaml` | The explicit routes without protobuf ownership. |
| `services/accounts/openapi/api.swagger.json` | Checked-in public OpenAPI document. The same generator writes the frontend copy at `services/frontend/code/src/gen/openapi/api.swagger.json` for its standalone documentation route. |

The strict binding file covers every surface service exactly once. Twenty-six
services use generated grpc-gateway registration; `PrincipalService`,
`DelegationService`, `InstallationService` and `WorkContextService` use the
modular `permissions` plugin registration. An
unknown field, missing/extra service, unsupported binding kind, duplicate
plugin, unsafe template, route collision, internal exposure, or ownership drift
fails generation.

The plugin registers the generated `InstallationService` transcoder as well as
the principal, delegation and Work Context transcoders. Its transport regression
test exercises every installation REST route through gRPC and preserves the
selected RPC's permission refusal; catalog presence alone does not prove a
handler is mounted.

## Runtime boundary

Accounts registers only catalog-selected services and wraps grpc-gateway in a
generated method/path allowlist. The allowlist is defense in depth: unknown,
wrong-method, and internal paths return 404 before reaching grpc-gateway. The
transcoder dials the generated Connect port, whose Connect-Go handler serves
Connect, gRPC, and gRPC-Web for all 36 services; it no longer depends on the
incomplete legacy raw-gRPC registration set.

Auth-gateway loads the 172 descriptor routes from generated Go and joins each
one to generated authorization metadata by canonical procedure. One
extension-only YAML file owns the fifteen routes without protobuf procedures.
Startup rejects disabled extension entries and any method/path collision with a
descriptor route, so the file cannot become a shadow descriptor inventory.

## OpenAPI publication

Codefly emits the unfiltered grpc-gateway OpenAPI document to the tracked,
generator-owned `generated/openapi-raw/api.swagger.json`. The proto companion
image is its sole generator. The `google.protobuf` well-known types are embedded
in the `buf` binary rather than pinned by `buf.lock`, and no template here
reaches a contributor's `buf`, so a workstation on a different one emits a
different `google.protobuf.NullValue` description and drifts the file.

The REST compiler
verifies every operation against `rest-surface.json`, rejects missing or
unexpected routes, normalizes path-parameter spelling, adds
`x-codefly-rest-schema` and `x-codefly-owner`, prunes unreachable definitions,
and writes the public document to `openapi/api.swagger.json`. The current raw
and public documents both have 172 operations; pruning reduces definitions
from 327 to 324.

## Regeneration

Run from `module/services/accounts`, with Docker running and a Codefly CLI at
or above 0.1.160:

```sh
codefly generate proto --proto ./proto --output .. --template accounts/proto/buf.gen.yaml
cd code
go generate ./pkg/business ./pkg/adapters ./pkg/cataloggen
```

Pass no `--path`: the template's own `inputs` select both owned trees, `saas`
and the implemented host interfaces under `host`. `--path saas` alone leaves
`host` out of the merged raw OpenAPI document (`strategy: all`), so the tree no
longer regenerates to what is committed. An implemented interface's
`google.api.http` mappings are not on this service's REST surface: the gateway
route compiler gives an interface procedure Connect routes only and
`RenderPublicOpenAPI` drops its operations.

The catalog step is the repository's own compilers run through `go generate`.
Codefly does not yet drive them through its generation lifecycle (an open
tooling gap at the Go agent and Core `Sync`); until it does, this is the
documented path, and CI's freshness checks hold its output to it.

The adapters step also emits `generated/api-contract-surfaces.json` from the
complete Connect registration catalog and the authority listener's allowlist.
Module `contracts.codefly.yaml` selects it with
`schema: codefly/module-contracts-config/v1` and
`surfaces: {accounts: generated/api-contract-surfaces.json}`. Paths are relative
to the named service; the CLI owns this configuration, outside agent `spec`.
`generated/gateway-routes.json` cannot substitute because it excludes
internal methods. From the workspace root, run `codefly generate contracts
host` and `codefly generate runnables host`, then repeat both
with `--check`. Generation and CI use released CLI v0.1.185, carrying #947,
without a local override. Host Go modules pin v0.18.0 and are tested with
`GOWORK=off`. The explicit inventory remains a labelled stopgap for missing
agent/Core listener metadata; its replacement contract is described in
[CALLABLE_SOURCES.md](./CALLABLE_SOURCES.md#generation-and-qualification).

The first line is the whole proto step. It runs the versioned proto companion
image with the service's own template, `proto/buf.gen.yaml`, which declares
every output the service owns: the Go, gRPC, grpc-gateway and Connect bindings
under `code/pkg/gen`, the raw OpenAPI document under `generated/openapi-raw`,
and the frontend's TypeScript under `../frontend/code/src/gen`. The companion
pins every plugin by its image tag and runs `goimports` over the Go it wrote,
so its output is what `generated-pins-gate` and CI's sync-drift check expect.
`--output ..` is load-bearing: the companion mounts only the `--output`
directory, so it must be `module/services` for the template to reach the
frontend tree beside accounts (a template path is relative to `--output`, and
runs in its own directory). Run it for every proto change, REST or not; a change
that does not reach the REST surface simply leaves `generated/openapi-raw`
byte-identical.

**The two-step spelling documented before CLI 0.1.160 no longer works.**
`codefly generate proto --proto ./proto --output . --local --template
buf.gen.local.yaml` now runs that template *inside* the companion too
(`--local` only selects the file). Its `go run …@version` plugins then download
inside the container and are killed, and its `npx --prefix ../frontend/code`
plugin cannot see a directory outside the `--output` mount. It fails without
writing anything. Do not delete `buf.gen.local.yaml`: `generated-pins-gate`
still reads the plugin versions it checks the generated Go against from it, so
it must keep naming the versions the companion image runs. (The gate's own
failure message still prints the old command; follow this section instead.)

Before changing any proto, run the command on the unchanged tree and require
`git status` to come back clean. That separates "my change churned the tree"
from "my toolchain does not match CI" (root `AGENTS.md`).

Codefly generation must run first because the REST compiler deliberately reads
the checked raw generator output instead of trusting a previous public
artifact. CI repeats this pipeline and rejects drift in the typed catalog,
accounts runtime, auth-gateway runtime, and filtered OpenAPI document.

The three executable-artifact consent methods on `ModuleCapabilitiesService`
are internal-only gRPC/Connect methods. They have no REST annotations and are
included explicitly in the module-authority listener. Their request carries a
module credential separately from its current signed parent and an installed
policy selector; neither an ordinary HTTP authorization header nor generic
perimeter access grants consent. See `MODULE_INSTALLATION.md` for the exact
identity, policy and lifecycle contract.

The receipt-maintenance methods `PruneSourceOperationReceipts` and
`LookupPruneSourceOperationReceipts` are authenticated, admin-only Connect
operations with no `google.api.http` mapping. They add no public REST route.
Input schema refusals from Invoke include BadRequest FieldViolation JSON
pointers; provider refusals carry their known decimal `provider_status` in
ErrorInfo metadata. The `SOURCE_OPERATION_OUTCOME_UNKNOWN` reason distinguishes
an unresolved, non-redispatchable effect from an ordinary provider refusal.

### Reviewed solution installation

`POST /v1/solution-installations/review` accepts the organization and a live
catalogue target UUID and returns the complete release/access/dependency review.
`POST /v1/solution-installations` accepts that unchanged review. Both require a
current organization administrator and use the same handlers as Connect
`InstallationService.ReviewSolutionInstall` and `InstallReviewedSolution`.
Retain the review for retries. Setup failure remains pending; the installation
read exposes its exact durable setup outcome and the required continuation.

### Reviewed GitHub branch publication

Two authenticated Accounts extensions serve a configured requester with an
organization administrator session. POST `/v1/datasource/github/branches:request`
opens an ApprovalReviewService review. POST
`/v1/datasource/github/branches:publish` resumes the exact approved request.
See [binding, payloads and recovery](services/accounts/TESTING.md#reviewed-git-branches).
