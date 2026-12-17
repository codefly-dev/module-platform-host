# @codefly-dev/saas-sdk

The TypeScript SDK a Platform Host consumer imports to reach the saas public API
— the TS twin of the Go `saas-sdk`. Two layers:

1. **Generated Connect client** — `connect-es` clients generated from the public
   accounts/connect API contract (`AccessibleScopeService`, `AuditService`,
   `DatasourceService`, `WebhookService`).
2. **Generated gateway-bound facade** — `accounts.New(gw)` binds the generated
   clients to a transport (the gateway seam) and exposes one accessor per
   service, mirroring the Go facade's `accounts.New(gw).datasource().method(...)`.

```ts
import { accounts } from "@codefly-dev/saas-sdk";

// gw is a connect-es Transport pointed at the running gateway.
const { datasource: source } = await accounts.New(gw).datasource().addGitHubSource({
  orgId,
  repo: "acme/widgets",
});
```

`accounts.New(gw)` exposes `.accessibleScope()`, `.audit()`, `.datasource()`,
`.directory()` and `.webhook()`, each returning the bound Connect client for that service. The
generated service descriptors are re-exported for consumers that build their own
clients.

`.accessibleScope().listMyAccessibleScopes({ orgId, resourceType, action })`
enumerates the scope nodes — data boundaries — the *bearer's own* principal may
act on. The subject is derived from the bearer, so the request carries no
`subjectId` and the call can never be an oracle about another principal. It is a
separate service from the administrative `PermissionService` precisely so this
read can ship: a generated binding is scoped to a whole proto file, and
`PermissionService` shares `authorization.proto` with role assignment, scope
grants, record shares and the decision oracles, none of which belong in a
consumer's tarball.

`.directory()` is the read-only organization directory for the same reason:
`listOrganizationMembers({ orgId })`, `listTeams({ orgId, memberId? })` and
`listTeamMembers({ teamId })` are the reads `OrganizationService` and
`TeamService` serve, under the same authorization (an organization member), in
`directory.proto` so the organization and team administration surfaces —
creating, renaming, deleting and re-membering — never reach a consumer.

## The data graph

On top of the audit facade, the SDK ships **data-graph tooling** that turns a
metric declaration into a bound audit query and produces the `data={…}` a
`<Dashboard>` renders.

The declaration is the contract-first data graph — named audit **events**,
**metrics** computed over them, and **dashboards** that lay metrics out as
widgets. A source metric filters one event and compiles to an
`AggregateAuditLog` query; a derived metric combines other metrics
(`sum` / `ratio` / `difference`). This SDK is the runtime half: it executes that
declaration against the audit RPC.

> The declaration shapes mirror the schema owned by
> `@codefly/saas-plugin-manifest` (the `dashboard` manifest slot). They are
> re-declared in `src/schema.ts` so the SDK builds independently; once that
> schema lands they collapse to a re-export.

```ts
import {
  createSaasClient,
  defineDataGraph,
  runDashboard,
} from "@codefly-dev/saas-sdk";

const sdk = createSaasClient(transport);

const graph = defineDataGraph({
  events: [{ name: "signed_in", type: "user.signed_in.v1" }],
  metrics: [
    {
      id: "logins_over_time",
      kind: "source",
      filter: { event: "signed_in" },
      groupBy: "time",
      bucket: "day",
      aggregation: "count",
    },
    {
      id: "logins",
      kind: "source",
      filter: { event: "signed_in" },
      groupBy: "event_type",
      aggregation: "count",
    },
  ],
  dashboards: [
    {
      id: "activity",
      title: "Activity",
      layout: "grid",
      widgets: [
        { id: "trend", metric: "logins_over_time", visualization: "line" },
        { id: "total", metric: "logins", visualization: "number" },
      ],
    },
  ],
});

const data = await runDashboard(sdk.audit, graph, "activity", { orgId });
// data.byMetric.logins_over_time is typed by the declared metric ids.
```

`runDashboard` resolves every metric once (source metrics concurrently, derived
metrics after their inputs) and binds each widget to its metric's series.
`runDataGraph`, `runMetric`, and `compileMetric` are exported for finer-grained
use.

## Chat streaming

The `@codefly-dev/saas-sdk/chat` subpath ships `useChatStream`, the streaming twin
of `runDashboard`: it owns the SSE/WS transport and produces the `messages`/`onSend`
that `@codefly-dev/ui/chat`'s pure `<Chat>` renders. The subpath is split out so
the SDK's main entry stays React-free; `react` is an optional peer.

The hook takes a `ChatStreamSource` — any object that, given the conversation so
far, streams the assistant reply as content deltas. An SSE reader and a
WebSocket client both satisfy it structurally, exactly as `runDashboard` takes
any `AuditAggregateClient`:

```tsx
import { useChatStream } from "@codefly-dev/saas-sdk/chat";
import { Chat } from "@codefly-dev/ui/chat";

const source = {
  async *send(messages, { signal }) {
    const res = await fetch("/api/chat", {
      method: "POST",
      body: JSON.stringify({ messages }),
      signal,
    });
    for await (const delta of readSse(res.body)) yield { delta };
  },
};

function Assistant() {
  const { messages, send, isStreaming } = useChatStream(source);
  return <Chat messages={messages} onSend={send} busy={isStreaming} />;
}
```

## Scope

Audit metrics support exact registered event names, organization/time context,
resource and collection filters, payload predicates, distinct logical counts and
numeric summaries. See [the scoped contract](../../../../../AUDIT_METRICS.md).
From 0.3.0, `MetricSeries.total` is nullable and `coverage` identifies empty or
partial observations. Render unavailable totals explicitly; do not coerce them
to zero. Cross-group distinct counts, averages, percentiles and ratios cannot be
summed into an overall scalar.

## Regenerating the client

The Connect client and facade under `generated/typescript` are generated from
the published accounts/connect API contract via codefly — the same contract
exported into the module package (`module/contracts/api`):

```bash
npm run generate
```

This runs `scripts/generate.mjs`, which performs **both** generation steps. The
first, `codefly generate client --from contracts:… --endpoint accounts/connect
--services AccessibleScopeService,saas.accounts.v1.AuditService,DatasourceService,DirectoryService,WebhookService`,
writes the bindings
(`generated/typescript/src/gen`), the `accounts` facade
(`generated/typescript/src/accounts_facade.ts`), and the resolved
`library.codefly.yaml` recording the contract digest. The second is the buf step
described below. Run the script — or the npm scripts that wrap it — rather than
the bare `codefly generate client` command: on its own that step emits whichever
foreign descriptors the CLI's core decides to, which is the omission the second
step exists to repair.

The `--services` flag scopes only the generated **facade** to the public
services. The accounts/connect contract is the full `saas.accounts.v1` package
descriptor, so the generator emits `_pb` bindings for the *entire* message graph
under `generated/typescript/src/gen` — well beyond those services. The
published tarball must not carry that whole graph (it includes internal
admin/authz/mfa/sso message shapes), so the build restricts what ships: `build`
compiles from `src` only (see `tsconfig.json`), and tsc emits just the generated
files the facade and its services actually reach. The `published-surface`
test asserts the shipped `dist` gen tree equals that reachable closure and never
contains an internal surface.

`npm run generate -- --force` refreshes the vendored contract and facade, then
its explicit generator script runs Codefly's proto generation with
`services/accounts/buf.gen.sdk.yaml`. That template uses the proto companion's
pinned TypeScript plugin and `include_imports: true` to generate the complete
import closure, including buf/validate and google/api. It avoids CLI-dependent
foreign import omissions and never repairs generated files by hand. The public
package still compiles only the closure reachable from its public SDK sources.

**The binding step runs inside the proto companion.** `codefly generate proto`
executes every plugin in the pinned companion image and mounts only its
`--output` directory, so the step runs from `services/accounts` with `--output
..` and `--template accounts/buf.gen.sdk.yaml` — the template writes into this
package, a sibling of accounts. The template used to reach the plugin through
`npx --prefix ../frontend/code`, which resolves against nothing inside the image:
the buf step then exits non-zero *after* the client step has already rewritten
the vendored contract, the facade and `library.codefly.yaml`, leaving a
half-regenerated tree. If a run fails that way, `git checkout` the `generated`
directory to get back to a known state.

**Regenerate through the script, never the client step alone.** Which `codefly`
you run decides what the *client* step emits — the generation recipe is
`//go:embed`-ed into the CLI through the core it vendors, and a build that calls
`MarkForeignImports` suppresses foreign-namespace files. The buf step that
follows is what makes the result reproducible anyway: it regenerates the whole
import closure through the companion's `@bufbuild/protoc-gen-es`, which must
equal the version `module/services/frontend/code/package.json` pins — the
composition gate compares every binding's stamp with that pin, so a companion
that moved alone fails there rather than landing silently. Run the client step
by itself and the bindings sit on whatever the client recipe emits instead — which is how this tree once landed on a
generator this repository does not pin, together with a foreign descriptor set
that did not match it (#728), with nothing local catching either because `tsc`
compiles from `src` only.

**The descriptor count is an output, not a target.** At the current pin the tree
vendors three third-party descriptors — `buf/validate` and the two `google/api`
files. The `google/protobuf` well-known types are absent because the generator
resolves every WKT to `@bufbuild/protobuf/wkt`; vendoring them would add files
nothing imports. The client step still writes them, and `buf.gen.sdk.yaml`
declares no `clean`, so the backstop supersedes what it re-emits and leaves those
behind — `scripts/generate.mjs` therefore prunes every third-party descriptor the
regenerated tree no longer imports, which is what makes the command above
reproduce the committed tree rather than a superset of it. A different pin may
emit them relatively again; then they are imported, and kept. Never restore or
delete a descriptor by hand to reach a remembered number — regenerate, and let
the gate below judge the result.

`scripts/ci/install-codefly.sh` is the authority for the default service-phase
CLI pin. The workflow's affected-service planner explicitly selects its newer,
plan-only pin from that installer's checksum allowlist. Check what you are about
to run, and what you got:

```bash
go version -m "$(which codefly)" | grep core   # want v0.3.20
head -1 generated/typescript/src/gen/saas/accounts/v1/datasource_pb.ts
# want the @bufbuild/protoc-gen-es version the frontend workspace pins
```

Run `npm run generate:bindings` alone after changing the source proto locally.
`TestGeneratedLibraryBindingsMatchThePinnedGenerator` (module composition) holds
the bindings to that pin, to a closed import graph, and to carrying no
third-party descriptor nothing imports; the contract-digest test beside it holds
the vendored provenance.

Because that closure is per **file**, which proto file an RPC lives in decides
whether it can ship at all. Adding a service to `--services` ships every message
shape in its file, so a caller-scoped read that shares a file with an
administrative surface cannot be published without the administrative shapes —
which is why `ListMyAccessibleScopes` lives in `accessible_scopes.proto` rather
than in `authorization.proto`.

## Building and testing

```bash
npm run build
npm test
```

## Publishing and versioning

The package is versioned (`version` in `package.json`) and consumed today as an
**npm workspace** package — the frontend app and any in-repo solution import
`@codefly-dev/saas-sdk` directly. It is published to GitHub Packages on release
alongside `@codefly-dev/ui` (see `scripts/publish-frontend-kit.mjs`); as a
Module-Federation singleton, the bytes a solution installs from the registry are
the bytes the host serves.

A consumer outside this repo needs the org scope routed to GitHub Packages with
a read token before `npm i @codefly-dev/saas-sdk` can resolve:

```
@codefly-dev:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_PACKAGES_TOKEN}
```

The frontend app pins this package at an **exact** version in
`module/services/frontend/code/package.json`, and `npm ci` refuses to install if
the workspace version no longer satisfies that pin — it stops treating the
dependency as local and goes to the public registry, where this package's older
versions do not exist. (No version literal is quoted here on purpose: this
paragraph previously named one and went stale the moment the package was bumped,
which is exactly the failure it is warning about. `package.json` is the authority.)
So a `version` bump is not self-contained: bump it only together with the matching
pin bump in the app's `package.json`, the `@codefly-dev/saas-sdk` peer/dev ranges in
`packages/saas-ui/package.json`, and a regenerated `package-lock.json`, in the same
change — otherwise `npm ci` fails. The `workspaceLinkSatisfaction` half of
`module/tools/module-verify.mjs` gates exactly this, so a missed pin fails in
seconds at PR time rather than several minutes into `npm ci`. Additive, backward-compatible surface changes therefore stay on the current
version until a release actually needs to move it.

## Browser OAuth authorization

The `@codefly-dev/saas-sdk/browser-oauth` entry point validates the client, requested resource, and scope at the authorization server and grants a code after sign-in. The grant carries the original PKCE challenge and the person's explicit consent. The server-side validator accepts the gateway resolved by Codefly. Browser calls use the current origin.
