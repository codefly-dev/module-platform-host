# Callable sources

The host owns OAuth credentials and outbound calls. A consuming solution imports
its manifest declarations through `DeclareSourceOperations`; a person connects
the source. There is no route-entry form, arbitrary-URL proxy, second credential
store, background call queue or per-organization provider-app registry.

## Wire and authority

The accounts **Connect endpoint** serves `DatasourceService.InvokeSourceOperation`
and `LookupInvokeSourceOperation`, including Connect JSON, gRPC and gRPC-Web.
The method is marked `codefly.runnable.v0.operation`; `tool` is absent.
Install the `accounts/connect/InvokeSourceOperation` derived package: the
`authority` listener remains limited to the existing module authority methods.
The host-generated surface inventory identifies each endpoint's served procedures;
Released CLI v0.1.185 uses it to derive packages only on Connect. Discovery
projects individual declaration schemas/effects/digests over this one binding.
The caller never chooses a destination, HTTP header, credential or method.

At startup Accounts registers the owner-aware `saas-datasource` audience
with Authority. It reserves the name and principal against external delivery
and withdrawal. The method policy requires `datasource.sources:read` for
discovery and receipt lookup, and `datasource.sources:invoke` for invocation.
The caller's installation supplies the binding and selected source IDs.
Registration creates no datasource installation or grants. Accounts still
checks the specific source and any additional read requirement at execution.

`ListSourceOperations` reads the current declarations through the same Connect
endpoint. Interactive readers retain the membership and source-boundary gates.
A Work Context reader presents an idempotent `saas-datasource` capability with
an explicit `datasource.sources:read` scope naming the requested source. The
host verifies the capability and current authority on every request, then checks
its tenant, exact source scope, any borrowed-source delegation, membership,
personal ownership and source-boundary read permission before reading declarations.
An invoke-only scope or an unconstrained source kind cannot list declarations.
The result includes each declaration's schemas, effect, bound and canonical digest;
it grants no invocation authority and is not itself a model-facing tool projection.
Consumers must freeze the admitted declaration and separately authorize execution.

Invoke takes `org_id`, `source_id`, `operation`, `input_json`, `effect_id`, and
optional `expected_declaration_digest`. A consumer admitting a frozen operation
supplies its canonical `sha256:` declaration digest. A different live declaration
is refused with `SOURCE_DECLARATION_CHANGED` before creating an attempt or
calling the provider, including after waiting for receipt serialization.
For ordinary HTTP operations, omitting the precondition selects the current
declaration. The Host pins it for the duration of this invocation.
The precondition is part of the SDK request fingerprint; adding, removing or
changing it under an existing effect cannot replay a different request.
Lookup still takes only the original effect ID and recovers retained evidence
under current source-read authority after declaration replacement or removal.
`input_json` is a string containing exactly one JSON object. The complete
protojson request (proto field names, unpopulated non-optional fields included) is limited to
65,536 bytes. Declarations require a closed input-object schema; named template
parameters become escaped path components, listed query fields become query
parameters, and the remaining object becomes the body. GET and DELETE refuse a
body. The declared path is appended to the source base path, preserving escaped
segments. Remote schema references and schema loaders are disabled. Compiled
schema pairs are cached by the verified canonical declaration digest in a
bounded LRU; changing a declaration cannot reuse the old compiled contract.

Declarations bound provider output to at most 65,536 bytes. The response carries
`output_json` and a receipt with `effect_id`, RFC3339Nano `committed_at`,
`status`, numeric `provider_status`, and the same `output_json`. Both JSON strings
contain the validated output object. The full encoded response is limited to
1 MiB, including both copies and escaping overhead. Unknown outcomes use `{}` in both
output strings and `receipt.status: "unknown"`.

The effect ID is limited to the SDK's 128-byte bound and may be supplied in `X-Codefly-Effect-Id` or `Idempotency-Key` or the
request field. Empty or conflicting carriers are refused. Equivalent
header/field carriers, including matching headers, are normalized before hashing. Other request fields,
including the exact JSON text, are part of the SDK request digest: different
whitespace is a different request. Use the same request when recovering.

Interactive callers pass organization membership and the source-boundary role
gate. Work Context callers present the existing delegated-audience exchange's
`saas-datasource` capability with an explicit `datasource.sources` source scope.
Every invocation requires invoke. Every READ_ONLY invocation also requires
read on the same source, including a POST declared as a lookup. Lookup
requires read. Review invoke-only grants before upgrading. Verify the
upstream operation has no side effects before declaring it read-only.
HTTP reads recheck permission before dispatch and after a successful response. The host checks current delegation/binding/revision, owner membership,
boundary permission and personal ownership. Invoke also fences the current
declaration, including on replay. Source access is checked before the effect
binding: a member without boundary access, or a different personal-source owner,
gets the same PermissionDenied response whether another actor's effect exists or
not. If the source itself was removed, only the caller's own retained attempt
can turn NotFound into `SOURCE_EFFECT_BINDING_CHANGED`.
The lookup request contains only `effect_id`; its tenant and source
binding are recovered from verified identity and durable attempt metadata.

## Receipts and uncertain outcomes

The SDK receipts guard serializes `(tenant, effect_id, method)` and verifies the
request digest. Its Postgres reads use the request pool under tenant RLS.
`receipts.Record` writes the full response using the exact org transaction that
commits the host result. The receipt SQL adapter reserves pool capacity for that
transaction while the SDK serialization hold has a connection.

Before sending HTTP, the host commits an attempt marker containing only actor,
source, operation, declaration digest, request digest and disclosure flag. A committed receipt
replays without a provider request. An effect with a different input is refused.
The attempt marker survives process death, a lost mutation reply, a provider
5xx, an invalid mutation output or failure to commit the local result. It never
expires automatically: a remote mutation cannot be rolled back with Postgres.
Lookup reports unknown when that marker has no committed receipt and never
contacts the provider. NotFound `source effect not found` means no attempt
marker remains; a same-ID retry is safe. Once an attempt exists, Lookup returns its
retained receipt with protected output hidden if the declaration changed or was removed. If the output
expired or no receipt committed, it returns `unknown`. The actor still needs
current source read authority. Removing a declaration never turns an attempted
effect into NotFound. An ordinary HTTP read can retry the same request after a local commit failure.

A trustworthy provider 4xx refusal clears the attempt and reports
FailedPrecondition; 429 clears it and returns the same `DATASOURCE_RATE_LIMITED`
ErrorInfo/RetryInfo shape as FetchDatasourceFiles. Transient ordinary HTTP read failures
can be retried. Unknown mutations use `SOURCE_OPERATION_OUTCOME_UNKNOWN`, a
non-retryable FailedPrecondition; using the same effect again still cannot send
another request. A new effect is a new authorized call, not recovery. Provider
refusals include their known HTTP code as decimal `provider_status` ErrorInfo
metadata. Re-invoking a retained effect whose declaration was removed returns
FailedPrecondition with `SOURCE_OPERATION_DECLARATION_REMOVED` and
`receipt_status` metadata (`committed` or `unknown`), without dispatching. Recover
the original effect with Lookup; a new ID is never a recovery mechanism.
InvalidArgument input refusals include a BadRequest FieldViolation
whose `field` is the JSON pointer, without input values.

`PruneSourceOperationReceipts` and `LookupPruneSourceOperationReceipts` expose
receipt cleanup as a second host Runnable on Connect. Shared sources require an
organization administrator; a personal source requires its owning member. Both
need the selected source permission, including on replay. The composition
schedules its `accounts/connect/PruneSourceOperationReceipts` binding in the
runtime, resolving the same `source` slot; it has no `tool` exposure. A call
removes at most 1,000 responses. Schedule it frequently
enough to drain the source; a full batch means more may remain. There is no
host timer or queue. A host with no scheduled binding does not run retention.
The cutoff is Invoke's declared `total_timeout` plus a 24-hour lookup grace.
The operation deletes only that source's expired receipt responses (including
its own old cleanup receipts), with cleanup, audit and the new SDK receipt in
one tenant transaction. It retains compact effect markers permanently, including
unknown mutations: removing the last marker would permit an old mutation to run
again. After output expiry, mutation Lookup returns `unknown` with `{}` and the
same effect still cannot redispatch. A bounded retention window for opaque
caller-chosen effect IDs cannot remove this last marker while preserving that
guarantee.

Each outbound exchange disables connection reuse, so the HTTP transport cannot
transparently replay a method after losing a reused connection. The declaration
owns the effect even when a provider uses GET for a mutation.

Calls share the existing credential budget Scheduler with API sync and use
PriorityInteractive. New source configurations persist a deployment-keyed HMAC
budget identity, without storing the credential in the budget key. Legacy API
sources retain their source-scoped fallback until reconnected.

## OAuth and disclosure

`client_credentials` keeps the client secret, cached access token and expiry in
the existing datasourceCipher envelope. Authorization-code linking uses the
existing datasourceAccountLinker seam, PKCE S256 and committed one-time state
bound to organization/person/source/connector/redirect. The deployment-wide
`datasource-oauth` configuration group provides app metadata, client IDs and
secrets. This version accepts one registration, under `api`, and cannot shadow
a connector-owned linker. Authorization-code envelopes hold only provider
tokens and expiry; refresh resolves the client ID, secret, token URL and scopes
from the current deployment registration, so app rotation does not require
copying a new secret into every source. This generic link identifies a source authorization, not a provider
subject or email; it is not a provider-directory ACL mapping. Its account link
is recorded under connector `api` and provider account `source:<source id>`,
which is how a client finds the link for one source. Deleting that link record
does not remove the authorization stored on the source.

## Connecting in the UI

The host's kit (`@codefly-dev/saas-ui`) connects a person to one API with
`ApiSourceCard`: given a base URL and, optionally, the operation declarations
to declare, it creates the person's `api` source with
`API_CREDENTIAL_KIND_OAUTH2` + `GRANT_AUTHORIZATION_CODE` when they have none,
declares the operations, begins the link with that `source_id`, and completes
it on the page the provider returns to through `DatasourceAccountLinks`
(`connector="api"`, `sourceId`). Where the API and its declarations come from is
the caller's decision; the card takes them as props. The kit's README
describes the states and the refusals it words.

## Who connects a personal source

A personal source (`api`, `API_CREDENTIAL_KIND_OAUTH2` +
`GRANT_AUTHORIZATION_CODE`, no `governance`) is its connecting person's: only
they list, read, sign in for or call it. It administers nothing, so `AddSource`
and `DeclareSourceOperations` do not require an organization administrator for
it. Who answers for the session decides instead (`personalSourceHolder`):

- an organization administrator in their own session connects as before;
- a member in their own session needs `datasource:invoke` on the scope node the
  source goes under, which every call on it needs anyway;
- a cast needs the **team** to hold it there, and nothing of the person's own
  counts. The source is still the person's, never the team's;
- a role view is refused, as for every operation it cannot narrow.

A member's source names an existing node (`boundary_node_id`); creating a
collection by label stays an administrator's. It records no source delegation
for any module. Only its owner declares its operations (the administrator role
over another member's personal source decides nothing). A cast passes the
role-view gate only with requests that can be about a source of its own
(`castAsksForItsPersonsOwnSource`: a personal `AddSource`, and
`DeclareSourceOperations`, `BeginDatasourceAccountLink`,
`CompleteDatasourceAccountLink` and `InvokeSourceOperation` naming a source),
and each handler refuses one about any other source with the cast's refusal. An
organization's own source and a governed one are unchanged.

Every read of and call on a source a cast's session makes is decided by the
team's grants alone (`sourceCaller`), or refused by name (`refuseCast`):

- `InvokeSourceOperation` calls only a source of the person's own that no
  solution governs, where the team holds `datasource:invoke`, decided in `sourceOperationAccess` before the
  call and again after the receipt guard's hold. An organization's own source
  is refused to a cast even where its team holds `datasource:invoke` there:
  that is the member's to call in their own session.
- `ListSourceOperations`, `LookupInvokeSourceOperation` and
  `LookupPruneSourceOperationReceipts` need the team to hold `datasource:read`
  on the source's scope node, and a cast is never the organization
  administrator for a receipt prune.
- `ListSources` and `GetSource` show a source of the person's own only where the
  team holds `datasource:read`. A governed source is read by the team's
  installation roles (the cast's session is named to the authority core).
- `LookupReconcileSource`, decided by ownership or administration, and
  `ListMyDatasourceAccountLinks`, the person's own provider accounts, are
  refused to a cast.

In a member's or an administrator's own session, and in a role view, nothing
changes. A call borne by a Work Context carries no session and is still decided
for the capability's owner: a capability rooted in a cast is not yet narrowed
to the team on this host.

Refresh and client-credentials resolution reuse the credential row lock.
Transport uses the resolved-IP egress guard and same-origin redirect policy.
The guard runs at connect time, on the address DNS returned, for the operation
call and every OAuth token exchange alike, and admits only an address on the
public internet. That judgement is `auth.IsPublicDestination`, the one
classifier shared by these guarded egress paths: callable sources (operation
calls and OAuth token exchanges), the documentation crawler, the object-store
connector, outbound webhooks and the Slack notifier that shares their client,
and Client ID Metadata Document fetches. Each of those guards is tested against
the same vectors, `pkg/auth/egresstest`. The per-organization OIDC discovery,
JWKS and token clients (`pkg/auth/oidc`) are not guarded. No RPC exposes
`ConfigureOrgIdentityProvider` today, so no tenant can name their destination. It reads the
IANA IPv4 and IPv6 special-purpose registries rather than Go's `net.IP`
predicates, which call carrier NAT (`100.64.0.0/10`), benchmarking, reserved
and the IPv6 transition prefixes "global unicast", and it bounds IPv6 to
`2000::/3`, the only block IANA allocates for global unicast. NAT64, 6to4 and
Teredo are refused outright rather than decoded, because a network-specific
NAT64 prefix cannot be recognised and a decoded public address is still reached
through a translator on the host's own network. A v4-mapped `::ffff:a.b.c.d` is
judged as `a.b.c.d`. A zoned address, or one the guard cannot parse, is refused.
Every guard asks one rule, `auth.AdmitsDestination`: that classifier, plus a
declared host a meshed cell resolves into its mesh egress range, described in
[Mesh egress](#mesh-egress). The one other exception is a local runtime's
explicit list of loopback addresses, described in [Local egress](#local-egress);
every address it does not list is still judged by the guard.
Named refusal/receipt/audit constructors discard provider error bodies and raw
transport errors. Credential reflection in a successful provider body is refused.
Audit records actor, source, operation, effect, effect ID and the closed outcome
vocabulary (`committed`, `refused`, `unresolved`, `rate_limited`), never input,
output, tokens or URLs. Failed operation resolution uses an `UNKNOWN` effect.

Once the caller and tenant membership are verified, a source scope or delegation
mismatch on Invoke, Prune, or either receipt Lookup emits one
`saas.datasource.operation.invoked` refusal through the existing owner emitter.
It retains the verified person, tenant, requested source and effect ID. Lookup
gets its source from the actor-owned attempt in that tenant. A refusal before declaration admission records `unknown` and `UNKNOWN`.
For any read-only operation the additional read scope is checked after admission,
so that refusal records the admitted name and `READ_ONLY`. Neither branch
reads a provider credential or the receipt body.
The original refusal code is preserved, with no dispatch or prune. The audit
write has an independent five-second deadline, so client cancellation does not
cancel it. Foreign-tenant requests and lookups that cannot resolve an actor-owned
attempt produce no source-operation audit row and disclose no receipt. Accepted
calls retain their existing engine/replay auditing; this adds no second event to
them. Reconcile uses its separate owner path and is outside this callable-source
refusal change.

`TestSourceOperationDelegatedRefusalAudited` drives the real mint and verifier
with a binding scoped to two sources and authority borrowed from just one;
`TestSourceOperationRefusalAuditPersists` exercises the same owner emitter and
payload against the tenant database.

## Mesh egress

On a cell whose ambient mesh carries egress, the mesh answers DNS for each host
the deployment declares as external reach with an address it allocated itself:
Istio ambient's auto-allocated ServiceEntry addresses, `240.240.0.0/16` by
default. It routes a connection to that address through its egress waypoint to
the real host. The address is reserved space, so the public-address classifier
refuses it, and without an admission every guarded path refuses the hosts the
cell exists to reach.

The rule every guarded path applies (`pkg/auth/mesh_egress.go`), to the
concrete address a connection is about to reach:

- a **public** address is admitted, as before;
- an address in the **mesh egress range** is admitted only when the deployment
  asserts its mesh (`internal-transport/mesh-protected=true`) **and** the client
  asked for a **hostname** that is declared, on the declared port, in
  `egress/HOSTS`;
- everything else is refused exactly as before: an IP literal (never a declared
  host, whatever range it is in), an undeclared hostname resolving into the
  range, and every loopback, link-local, metadata, private or other non-public
  address whatever name produced it.

Both conditions are needed. Any name a tenant controls can answer with a mesh
address, which the mesh then routes to whichever declared host owns it, so the
range alone would admit a tenant's name. A declared name answering with
`10.0.0.1` is not a mesh answer, so the name alone would admit it.

It is decided on the address actually dialled. Each guarded client resolves the
requested host, then dials each answer as an IP literal, with the dial's
Control hook judging that literal against the host:port the client asked for,
so a later DNS answer cannot replace a judged one. The webhook client keeps its
own resolve-and-pin dial and asks the same rule.

Configuration. The hosts are the environment's `egress` declaration for
`saas/accounts`, the same entry the cell renders its egress ServiceEntries
from; Codefly generates [`egress`](configurations/README.md#egress)/`HOSTS`
from it (`api.example.com:443,hooks.example.com:8443`) and delivers it to
accounts, so nothing here lists them. The mesh assertion and the range are
[`internal-transport`](configurations/README.md#internal-transport) values:

```
mesh-protected=true
mesh-egress-range=240.240.0.0/16
```

- **Nothing declared, nothing admitted.** No host is admitted at a mesh
  address until the environment declares one.
- **Inert without the mesh.** Declared hosts on a deployment without
  `mesh-protected=true` start the service and admit nothing: a declared host
  resolving into the range is refused there like any other reserved address.
  A `mesh-egress-range` without `mesh-protected=true` refuses startup, naming
  the keys, because a range is only ever set by hand for a mesh.
- **The range is bounded.** `mesh-egress-range` defaults to `240.240.0.0/16`.
  A configured prefix must lie inside `240.0.0.0/4` or `2001:2::/48`, the
  blocks Istio allocates from, which no pod, node, Service or metadata address
  uses.

## Local egress

A composition booted locally can prove an OAuth REST source end to end against a
stub provider and API running beside the host. It lists the stub's exact
addresses in `datasource-oauth/local_egress`, a configuration value
([configuration groups](configurations/README.md#datasource-oauth)):

```
local_egress=127.0.0.1:<provider-port>,[::1]:<api-port>
```

Replace each placeholder with the port reported by its listener.

The allowance holds to these rules:

- **Empty by default.** The shipped value is empty, and an empty value changes
  nothing anywhere.
- **Refused outside a local runtime.** A non-empty value refuses startup, naming
  the key, before any other startup check runs. A local runtime has to satisfy two
  facts the host already reads. First, the Codefly environment is `local`
  (`codefly.IsLocal`, which every other local-only exemption reads). Second, the
  process is not in a Kubernetes pod: it has no `KUBERNETES_SERVICE_HOST` and no
  projected service-account token or CA at their fixed paths. The pod check reads
  the same facts as the solution host's in-cluster identity. A host started by
  `codefly run` has none of them. A local Kubernetes cluster is refused too.

  What defeating both checks takes:
  - **The environment** is one variable, set by whatever renders the deployment.
  - **The pod facts** come from the kubelet, and no configuration value can set
    or clear them. A Codefly-rendered service pod mounts no service-account token
    by default (`automountServiceAccountToken: false`), so in such a pod the only
    pod fact is `KUBERNETES_SERVICE_HOST`.
  - So a deployment passes both checks only with control of the pod spec:
    `CODEFLY__ENVIRONMENT=local` plus an explicit container-env override that
    clears `KUBERNETES_SERVICE_HOST`. It cannot pass them through a
    configuration value.
  - A deployment that can name itself `local` has already lifted the refusals
    of the dev identity provider and the ephemeral signing key, which are worse
    than this allowance.
- **Explicit loopback `ip:port` entries only.** Each entry is one loopback IP
  literal and one port, written canonically. A hostname, range, CIDR, wildcard,
  zone, IPv4-mapped spelling, port 0 or non-loopback address refuses the whole
  value. Loopback never leaves the host's own network namespace. Even a host that
  got past the runtime check could reach only that namespace: never a metadata
  service, the cluster network or another tenant. Within that namespace,
  loopback reaches everything listening there:
  - on a developer's machine, every local listener, so the developer picks the
    port;
  - in a pod, every container in the pod, sidecars included. A mesh proxy's
    admin port is on loopback.
- **Never widens the public-address guard.** The allowance is checked at dial
  time against the resolved address and port, ahead of the guard. Any address it
  does not list is judged by the guard exactly as before. The allowance lives in
  its own file (`apisource/local_egress.go`) beside the guard, so each can be
  reviewed separately.
- **A value, never a file.** Codefly delivers it like every other group value.

It applies to the token exchange (refresh, `client_credentials`,
authorization-code) and the operation call alike. A Docker-runtime local run
reaches a stub through a private address and is not covered. Run the host
natively, which is the `codefly run` default.

## Generation and qualification

Core's option import closure is copied byte for byte under the accounts proto's
`vendor/` module and mapped to Core's registered Go packages. Generate only the
owned `saas` tree, then run business/adapters/catalog generation, contract export,
the frontend SDK script, and `codefly generate runnables host`. CI runs
`codefly generate runnables host --check` alongside contract drift checks.
The accounts registration generator emits `generated/api-contract-surfaces.json`
and module-level `contracts.codefly.yaml` selects it for the CLI:

```yaml
schema: codefly/module-contracts-config/v1
surfaces:
  accounts: generated/api-contract-surfaces.json
```

The inventory path is relative to the accounts service. The selector is owned
by the CLI and does not belong in the service agent's `spec`.
Authority's inventory comes only from `ModuleAuthorityProcedures`; Connect's
comes from the full registration catalog, including internal procedures. Both
exports retain the complete descriptor for schemas. Only the two Connect
packages (`InvokeSourceOperation`, `PruneSourceOperationReceipts`) are derived,
with their paired Lookups; neither operation is served or exported by authority.
The cataloggen suite checks inventory drift against the registration catalog and
authority allowlist before contract/Runnable drift checks consume it.

Classification: this explicit inventory is a **hack/stopgap** for the released
agent/Core protocol's missing per-listener served-method report. Core v0.18.0
exposes Connect as HTTP metadata, and the agent's gRPC dependency facade does
not describe either listener's complete surface. Replacing the inventory needs
an endpoint-local served set for both gRPC and Connect, including the difference
between absent metadata and an explicitly empty set, populated from registration
and listener restrictions. The host generator preserves those routing owners;
the CLI consumes its output and does not invent or widen authority. Moving the
selector into the CLI-owned configuration is a **fix** to the ownership boundary.

The generated frontend catalog publishes `datasource:read` and
`datasource:invoke` as permissions and API-key scopes. Its frontend test checks
those names, scope membership and permission recognition; the Go cataloggen
fixture-equality test checks the complete catalog against its source. Vocabulary
totals are not a contract: adding a permission must not invalidate an unrelated
fixed-count assertion.

After changing the audit registry, run `go test -tags pure ./pkg/business -run
AuditEventsContribution -update` from accounts/code, then `go run
./cmd/module-package run-generators --module ..` from module/tools to regenerate
the event contribution and every composed catalog.

The operations conformance suite is independent of sync conformance. Its
in-memory and httptest fixtures qualify HTTP and host decisions; real business
tests require Postgres and Vault booted by Codefly. Test results and any boot or
Core/CLI delivery blocker are recorded in the PR; a compiled test is not a passed
integration test. The callable-sources handbook decision is accepted (proposal
#269, merged in handbook PR #271). Host suites run with `GOWORK=off`. Generation and CI select the exact
CLI source candidate documented in `AGENTS.md`, which exports the owned API
and implemented host interfaces together. The root and tools Core pins validate
that multi-package contract; service pins remain independent. This candidate
is not release qualification. The CLI preserves scope
slots in operation documents and resolves composition selections during
preparation, checking that the called endpoint serves both Invoke and Lookup.
A passing generation drift check alone does not qualify the delivery path.

## Read-only receipt rollout

Migration 91 adds a disclosure flag for read-only results.
Pause callable traffic, migrate the store and upgrade all Accounts readers
and writers before resuming. This affects existing HTTP sources too.
New read-only attempts and retries of receipt-free legacy HTTP reads
protect both output fields. After declaration replacement or removal,
Lookup returns committed evidence with both fields set to `{}`. Existing
committed legacy receipts and mutations retain their disclosure rules.
A retained result cannot reflect independent changes at the provider.
Revoke Host access when provider access changes.

Once protected attempts exist, recover forward. Retention deletes receipt
bodies but preserves the attempt markers, and rollback refuses to remove
their disclosure policy. Never discard attempt markers to roll back.
