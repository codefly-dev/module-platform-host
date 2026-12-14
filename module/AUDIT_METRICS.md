# Scoped audit metrics

`AuditService.AggregateAuditLog` is the sole aggregation backend. Graph event
names are the exact registry names; schema major versions are separate metadata.
The runtime does not append `.v1`. All requests still require organization audit
read authority. Resource/collection filters additionally require current read
access; possessing `audit:read` does not bypass that check.

`saas.installation.created` records `allowed_audiences` and `allowed_scopes`
as string arrays, matching the installation's supplied ceilings. The typed
registry and its database schema projection use that same array shape; callers
must not join or JSON-encode the arrays into strings. Audit schema validation
warnings are advisory and do not by themselves reject an installation or drop
its audit record. Authorization and transaction failures remain separate.

## The daily archive is not a metric, and not immutable either

`audit-archive/AUDIT_ARCHIVE_URI` turns on a scheduled export of each complete
UTC day's audit log to the composed object-storage service's own bucket, with a
receipt per day in the audit log (`saas.audit.archive_exported`: the day, the
object key, its digest, the byte and event counts). It is not part of the
scoped-metric surface this document describes and nothing here reads it.

It is named here only to keep one claim from being made by omission: the archive
is tamper-**evident**, not tamper-**proof**. The write is create-if-absent and
the receipt carries the digest, so a replaced object disagrees with the trail —
but the object itself is immutable only once the bucket carries an object-lock
or retention policy, which belongs to the infrastructure that provisions the
bucket and not to this module. [AUTHZ.md](../AUTHZ.md) § "The daily archive, and
what \"sealed\" currently means" is the full statement.

## Configuration recipes

The SDK supplies `orgId`, `from`, and `to` through `runDashboard`'s viewer context.
Both time endpoints are inclusive; reversed windows fail. A source metric can use:

```json
{
  "id": "completed_jobs",
  "kind": "source",
  "filter": {
    "event": "sync_done",
    "resource": "datasource",
    "resourceId": "connected-source-id"
  },
  "groupBy": "event_type",
  "aggregation": "count_distinct",
  "field": "payload:job_id"
}
```

Declare `sync_done` as `saas.datasource.sync.completed`. `resourceId` is the
connected source ID, not a collection node ID. Accounts loads that source under
its organization, resolves its **current** `BoundaryNodeID`, and checks the
viewer's current `documents:read` grant through an exact node lookup in the
same transaction. The lookup shares its predicates with scope listing. Existing
and newly connected sources use identical logic. Missing sources/bindings, a
changed binding the viewer cannot read, and revoked grants deny the read. There
is no registration migration or copied permission engine.

For a document collection use `filter: {event: "ingested", collectionId:
"collection-node-id"}` with event `saas.document.ingested`. Accounts checks the
same current collection grant and adds `payload_contains.boundary` itself.
Conflicting boundary predicates fail. Only registered `saas.document.*` events
with a boundary field support this filter. Optional `payloadContains` string
predicates (such as `version` or `correlation_id`) are ANDed with it. An additional
`resourceId` requires its own registered-record read permission as well.
Naming a collection through `payloadContains.boundary` on one of those events is
the same read as `collectionId` and takes the same grant check: accounts
promotes the predicate into the scoped path, so the two spellings of one filter
cannot authorize differently.

This check scopes a filter; it does not make collection activity confidential
from the organization. Organization-wide aggregation remains an organization
audit read, so a member with organization audit authority can still group by
`payload:boundary` and see per-collection counts without holding any collection
grant. Do not build an access-control boundary on `collectionId` alone.

See [the configuration-only graph](./examples/scoped-audit-dashboard.json).
Replace the two placeholder IDs with the selected source and collection IDs.
The graph uses the existing shared dashboard renderer and requires no aggregation
handler in a consuming solution. Both the SDK graph and host dashboard DSL accept
`resource`, `resourceId`, `collectionId`, and `payloadContains`.

## Producer contract and availability

Accounts dispatch/validation events use row `resource="datasource"` and
`resource_id=source.ID`. Ingestion workers emit through
`ModuleCapabilitiesService.EmitAuditEvent`, authenticated by a module Work
Context and the current tenant-bound module registry entry. That RPC
writes row `resource=scope.solution`, `resource_id=scope.entry_id`, and payload
`solution=scope.solution`; the actor is the attributed actor supplied by the
emitter. `entry_id` is stored verbatim: it is a text column, so an entry id of
any shape (a ULID, a provider's object id, a content digest, a numeric id) is
the row's resource id. It must be an opaque identifier that carries neither
record content nor personal data, and that requirement is enforced rather than
asked for: it is not a payload field, so no PII redaction applies to it, it is
exported as written on every path, and the append-only table keeps it for the
whole retention period with no way to correct or erase it. A value carrying a
path separator, an `@`, whitespace or a control character is a locator rather
than an identifier, and the host drops it to no resource id — which is what the
writer used to do to it — without refusing the emit, so the event still lands.
A producer with a path, a filename or an address to record puts it in a declared
payload field, which is the field the redaction machinery can reach.
The actor column is a principal id, and the host resolves the actor a module
sends against the module's authenticated identity: a principal id in any
spelling is stored canonical; the module's own principal is recorded as
`actor_type=system` and any other principal — a subject the module acted for —
as `actor_type=agent`, but only once that subject is a member of the tenant the
row lands in, so a module bound to one tenant cannot write another tenant's user
id into its trail. Note what that check does and does not assert: the host sees
no evidence of who acted and the module is the only witness, so a module-named
subject is the **module's claim**, not a verified initiator in the sense
`AuditActor` carries elsewhere. A subject the tenant does not contain is refused
the same way an unresolvable actor is, and a membership read that fails surfaces
as `Internal` rather than being read as "not a member" — it proves nothing either
way, and a row written under a guessed actor can never be put right. A process label of the module's own, `system:<process>`
(lowercase), is the module's own work and is recorded as the module's principal
with `actor_type=system`. Any other actor names no principal and is refused with
`FailedPrecondition` (`module audit actor names no principal`), never stored
with the actor blanked; the event is well formed, so a producer keeps it pending
rather than settling it as invalid. The directory the audit surfaces name actors
from (`ListPrincipals`) lists each module that may act in the organization under
its prefix, on the first page — the page every directory walk reads, and taken
from that page's own budget so the page still honours its `page_size` — so a
module's rows read as that module rather than as an unknown actor. Such an entry
has no stored row: it carries no `created_at`, and `GetPrincipal` and
`RevokePrincipal` answer `NotFound` for it, which is the fail-closed answer.
Its authority comes from the module registry, derived from delivered authority
inside the module envelope, so withdrawing the authority or narrowing the
envelope is what removes it.
Therefore source completion/failure producers must send
`scope.solution="datasource"`, `scope.entry_id=<source-id>`. A different identity
does not silently match this source filter. Document producers must send the
actual collection node in `fields.boundary`, with the document entry as entry_id.
No consumer-specific identity is built into the module.

A composed module also files events of its own through the published audit
interface, `host.audit.v1` (`codefly.dev/audit`): it declares its whole set of
event types and emits one of them into the journal of an organisation where it
is installed. Each is a row of type `saas.module.event_filed` with
`resource=<module>`, the module's principal as a `system` actor, and the
module's own type, subject, actor and detail in the payload. Those types are
the module's set (`host_audit_event_types`), not rows of `audit_event_types`,
so they are not facets of the registry: a reader filters them by payload
(`module`, `type`). See
[services/accounts/HOST_INTERFACE.md](./services/accounts/HOST_INTERFACE.md#a-modules-own-audit-events-and-notifications).

Registered source completion/failure fields are `job_id`, `processed`,
`new_versions`, `deleted`, `failed`, `attempt`, `retryable`, plus source/provenance
fields. Count distinct `job_id` for logical completed/affected jobs; use count
only when measuring attempts. Failed attempts may later complete. Dispatch is
not completed ingestion. `processed` and `new_versions` do not establish index
readiness. Summing per-attempt counts is not a deduplicated document total.

`saas.document.read` and `saas.document.search` are observational version-1
contracts. `boundary`, `correlation_id`, and `outcome` are required nonempty
strings; measurements remain optional. In addition to document provenance they accept:

| Field | Meaning |
| --- | --- |
| `boundary` | Authoritative collection node ID |
| `correlation_id` | Stable logical operation identity across transport retries |
| `outcome` | `returned`, `empty`, `denied`, or `failed` |
| `result_count` | Observed returned entries/results; zero only if observed |
| `duration_ms` | Observed elapsed milliseconds |

Emit a separate event for each collection involved in a multi-collection search,
with the same correlation ID and only that collection's counts. Use a stable
per-collection emission idempotency key to collapse transport retries. These
records describe evidence access, not answer success. Their registration alone
does not prove an installed producer emits them. Never include raw queries,
prompts, contents, excerpts, credentials, or provider responses. Unknown payload
fields are rejected by the module emission API.

Answered/refused/failed query outcomes, citation counts, token usage, index-ready
and committed-document counts still require confirmed producer events. Do not
substitute these read events or source dispatch for them. A complete aggregation
cannot prove that an emitter has reported every operation.

`saas.document.dead_letter_redriven` records an operator re-queuing a
document's dead-lettered derivation, one event per re-queued producer run. The
entry is entry_id and the emission is refused without one. In addition to
document provenance it requires:

| Field | Meaning |
| --- | --- |
| `version` | The document version the re-queued run derives from |
| `correlation_id` | The operator's whole redrive, repeated on every entry it re-queued |
| `producer` | The stage that had given up, at most 128 bytes |
| `error_class` | `permanent`, `exhausted`, `cancelled`, or `unknown` |

`permanent` means a stage called the input unreadable and `exhausted` that the
retry budget was spent. `cancelled` is a run abandoned with no verdict — dropped
in flight, or dead-lettered by hand — and `unknown` a dead letter that carries no
classification. Record what the dead letter says; a run that fits neither of the
first two is `cancelled` or `unknown`, never filed as unreadable input. All four
are required nonempty: a blank is refused, not stored as an unnamed stage.

The failure text itself is never on the spine. Unknown payload fields are
rejected and `producer` is bounded, so there is no field to put it in.

The emission idempotency key is required and is correlation ID, entry and
producer. Keyed on the operation rather than on the entry alone, a transport
retry of one re-queue collapses to a single row while a genuinely second redrive
of the same entry still records. An empty key deduplicates nothing, so the
emission is refused rather than double-counting a replayed response; the host
cannot supply the key itself, because only the emitter knows whether two emits
are one operation retried or two real operations.
Count distinct `correlation_id` for operator redrive operations and rows for
re-queued runs; a redrive interrupted part-way leaves the rows it completed, so
the two counts disagreeing means an incomplete operation, not a small one.

A dry run, and a run the redrive left alone, record nothing.

`saas.document.read_unscoped` and `saas.document.search_unscoped` are
observational version-1 contracts for a read or a search that involved no
collection: the caller could read none, or its request resolved to none.
`saas.document.read` and
`saas.document.search` each record one collection and require its boundary, so
without these the refusal and the empty answer reached only the producer's own
log. Neither requires an entry or an emission idempotency key. Their payload is:

| Field | Kind | Required | Meaning |
| --- | --- | --- | --- |
| `solution` | string | no | Names the solution, as on every document event |
| `actor_principal_id` | uuid | no | The acting principal |
| `owner_principal_id` | uuid | no | The owning principal |
| `initiator` | string | no | A provenance string, such as a webhook delivery id |
| `correlation_id` | string | yes | Stable logical operation identity across transport retries |
| `outcome` | enum | yes | `empty`, `denied`, or `failed` |
| `duration_ms` | int | no | Observed elapsed milliseconds |

They are types of their own rather than `saas.document.read` with an optional
boundary, because the registry declares each field's requirement on its own and
cannot state "boundary is required unless the outcome is denied, empty or
failed". So `boundary` is not a field, and a payload naming a collection is
refused as an unregistered field. `returned` is not an outcome, because evidence
is always returned from some collection and belongs on the scoped type, and
there is no `result_count`, because with no collection there is no result to
count. Nor is there a `version`. A refusal is the outcome `denied`, never a type
of its own. No field is bounded or marked PII; unknown payload fields are
rejected, so there is no field to carry a query, a prompt or an excerpt.

`saas.document.confirmed` records a person confirming the value a reference
read at one version of a document: an append-only fact about that reference.
It is a transactional version-1 contract recorded only when the confirmation
commits — the module appends the event in the same transaction as its
append-only confirmation row, and a refused confirmation writes nothing — so it
carries no `outcome`. The entry is entry_id and the confirmation id is the
emission idempotency key, so a retried emission collapses; the emission is
refused without either. Its payload is:

| Field | Kind | Required | Meaning |
| --- | --- | --- | --- |
| `solution` | string | no | Names the write, with `version` |
| `version` | string | yes | The document version the reference was read at |
| `boundary` | string | no | The data boundary (scope node) the write landed in |
| `actor_principal_id` | uuid | no | The acting principal |
| `owner_principal_id` | uuid | no | The owning principal |
| `initiator` | string | no | A provenance string, such as a webhook delivery id |
| `extractor` | string | yes | With the three rows below, names the reference confirmed |
| `extractor_version` | string | yes | |
| `field` | string | yes | |
| `format` | string | yes | |
| `address` | string | yes, at most 1024 bytes | The reference's position in its format's own notation |

The version and every reference field are required: a confirmation that cannot
say which version and which reference it confirmed is not one. The confirmed
value is deliberately not a field — the spine records that a reference was
confirmed, where, and by whom, never what it read — so a payload carrying it is
refused as an unregistered field. No field is marked PII.

`saas.document.extractor_revised` records an extractor attached to a document
being revised: attached, corrected or retired. It is a transactional version-1
contract. The entry is entry_id, and the emission is refused without it or
without an emission idempotency key. The native extractor itself stays off the
trail; its digest names it. Its payload is:

| Field | Kind | Required | Meaning |
| --- | --- | --- | --- |
| `solution` | string | no | Names the write, with `version` |
| `version` | string | yes | The document version the revision was derived from |
| `boundary` | string | no | The data boundary (scope node) the write landed in |
| `actor_principal_id` | uuid | no | The acting principal |
| `owner_principal_id` | uuid | no | The owning principal |
| `initiator` | string | no | A provenance string, such as a webhook delivery id |
| `extractor_key` | string | yes, at most 128 bytes | The extractor's key |
| `revision` | int | yes | The key's revision |
| `digest` | string | yes, at most 64 bytes | The revision's digest, which names the native extractor |
| `parent_digest` | string | no, at most 64 bytes | The parent revision's digest; a first attachment has none |
| `retired` | bool | yes | Whether the revision retires the key |
| `request_type` | string | yes, at most 128 bytes | The native request type |
| `proposal_kind` | string | yes, at most 16 bytes | What proposed the revision |
| `proposal_source` | string | no, at most 512 bytes; **PII** | The proposing run, receipt or derivation |

Everything a revision always names is required. `proposal_source` names the
proposing run, receipt or derivation, but nothing bounds it to an identifier: it
is an unvalidated string, so it is marked PII and redacted from exports and
webhooks. It is the only field of the four types so marked.

On all four types, a required string, uuid or enum field means a nonempty,
non-blank value, not merely a present key; a required int or bool is satisfied
by `0` or `false`, which are values. The registry,
`services/accounts/code/pkg/business/audit_registry.go`, is the source of these
tables.

## Version acknowledgement

Successful aggregate responses include `scope_contract_version: 1` (Connect JSON:
`scopeContractVersion`), including empty results. SDK graphs, host dashboard hooks
and imperative previews require this acknowledgement whenever `resourceId`,
`collectionId`, or nonempty `payloadContains` is used. Missing or unsupported
versions fail with a contract error: an older server may ignore unknown request
fields and return organization-wide counts, so even an empty response cannot be
accepted without acknowledgement. Upgrade the server before scoped clients.

SDK facade metadata and bindings are generated from the same exported contract
snapshot under `contracts/api/accounts/connect`; unpublished accounts protos are
never the SDK binding input. Regenerate the export before generating the SDK.

## Unknown and partial results

Empty queries have no points and render as no data, in the form the widget's
visualization has for it (see *How a resolved series is drawn*). Numeric sums with no
numeric observations omit their value, just like averages/percentiles; an emitted
zero stays zero. `samples[alias]` reports observations before reduction (so
repeated logical IDs are not mistaken for missing telemetry). Fewer samples than
events means partial telemetry. Older servers without samples cannot establish
numeric completeness.

SDK series expose `coverage: complete | partial | empty` and nullable `total`.
Time buckets are **UTC** days, weeks and months, whatever zone the database
session runs in, and every key reads `YYYY-MM-DDT00:00:00+00`. Keyed in the
session's zone, a key's offset would move across daylight saving, so neither a
bucket the aggregate did not return nor the kit's UTC label could be placed.

A count, distinct count or sum grouped by **time** is zero-filled where the series
is produced, in the SDK's `runMetric`: every day (or week, or month) from the
first bucket the aggregate returned through the end of the range — the bucket
holding `to`, or today for an open-ended query — that it did not return gets a
`0`, because no event matched there. Without it a chart spaces points by
position, so a day with no events vanished and the line ran straight over it,
and the days since the last event vanished too, so the newest point and the
"vs previous bucket" delta read an old day as the latest. The current bucket is
in progress, so its value is so far. An average, minimum, maximum or percentile
has no value over no events and is not filled; a bucket the aggregate *did*
return whose value was dropped as unknown stays out and keeps the series
partial; days before the first bucket are not filled; returned keys that
disagree about their offset are left as they are rather than given a guessed
one; and a series made only of filled zeros has no total.

A derived metric over such series reads a day an input has no bucket for as
that input's `0`, wherever the day falls: a failure rate whose failures start
after the requests, or never happen, reads `0` on those days and stays
complete, rather than dropping them as missing telemetry. A day no input had
events on has no ratio (0/0) and keeps the series complete; a sum or difference
of such series is filled the same way and can feed another derived metric. An
input that is partial, or whose aggregation has no value over no events, keeps
a missing day unknown.

Missing derived operands and zero denominators stay unknown. Partial series keep
observed chart points with a visible label and withhold the total. Distinct
counts, averages, percentiles and ratios have no scalar total across multiple
groups; summing or averaging those summaries would misrepresent the result.
Sums and differences of complete additive inputs retain additive totals through
nested derived metrics.
The host DSL also withholds totals after top-N truncation. Authorization/RPC
errors remain errors, never empty successful results. Existing consumers of the
SDK must handle `total: null` when adopting this contract.

## How a resolved series is drawn

Every dashboard built from these series — the host's own pages, a solution's
declared dashboard, and a solution remote that mounts the kit itself — is drawn
by one renderer, `<Dashboard>` from `@codefly-dev/ui/dashboard`, with the kit's
**metric tier**. There is no second, plainer rendering: a consuming solution
does not have to ask which half of the kit its dashboard will get.

| Widget | Drawn as | Empty series | `coverage: "partial"` | `total: null` |
| --- | --- | --- | --- | --- |
| `number` | `StatTile`: the series total, in the widget's `format` and `unit`; a sparkline and a delta against the previous bucket when the metric is bucketed over **time** | `—` with a **No data** badge, never `0` | `—` with a **Partial data** badge | `—` with a **No total** badge when coverage is complete |
| `line` / `area` / `bar` | the kit's metric chart over a `ChartSeries` — axes from the appearance palette, a crosshair readout, a legend for two or more series, and every exact value in a visually-hidden data table | the chart's own **No data** plot, plus a **No data** badge on the card | the observed points still plot, with a **Partial data** badge on the card | nothing: a series widget shows no total |
| `table` | key/value rows | **No data yet.** | a **Partial data** badge on the card | — |

A widget's `format` names how its values are written — a scalar's number, a
chart's axis, readout and data table, and a table's values all write through the
one function `StatTile` uses — and the view's `percent` takes a value that is
**already a percentage**: 45 renders "45%". It is not a share — 0.4 renders
"0.4%". A data graph's `format: "percent"` means the opposite, a share from 0 to
1, because that is what a ratio metric produces. The two meet at exactly one
place: `runDashboard` multiplies a percent metric's points and total by 100 on
the widget it resolves (`byMetric` keeps the shares), so a declared 0.4 is drawn
"40%" on every mark, and nothing after it scales again. A producer of its own
with share semantics must do the same before the view.

A view may group its widgets into **sections**: `sections` lists them in the
order they are drawn (`id`, `title`, an optional `description`) and a widget's
`section` names the one it is drawn in. Each section is headed by the kit's
`DashboardSectionHeader`, whose title is an `<h3>`, and a widget inside a
section is titled `<h4>`, so heading navigation reads it as the section's child;
a declared section with no widgets is still drawn and says so; a widget naming
no section is drawn first, untitled, and keeps its `<h3>`. A view without
sections draws as it always has.

Two of those cells are the contract, not presentation. A `null` total renders as
a dash and never as `0`, because "cannot say" and "nothing happened" are
different answers and only one of them is in the data; and a series with no
points is no data rather than a zero, because the aggregate omits a bucket
instead of emitting an empty one. A sparkline and a bucket delta are drawn
**only** for a time-bucketed series: a line through counts grouped by event type
or region would assert an order, and a delta between two of them a change over
time, that a categorical grouping does not have. Both read the series in **time**
order, taken from the parsed bucket keys rather than from the order the
aggregate returned them in, so a series delivered newest-first reports the same
change — a delta's sign is drawn as a colour, and getting it from an array
position would paint a decline as a green rise.

A widget whose resolution **failed** says so only when it has nothing else to
say. With a series still in hand — a refresh that did not land — the tile draws
that series and carries a **Stale** badge instead, because values that are old
are still better than a blank card. Only a failure with nothing behind it reads
as "Unable to load."

A widget whose resolution was **refused** is the other case, and it keeps
nothing. "No access" is drawn before the series is read, and the host that
resolved the widget deletes the values it had cached — every revision of that
widget's declaration, at the read that was refused rather than in the component
displaying it, so a refusal arriving after the viewer moved on still lands.
Numbers this viewer is no longer allowed to read are a wrong answer, not a stale
one, and only a read that succeeds puts any back.

A host composes its own features around that renderer — `<Dashboard>`'s slots
take header actions, a layout (the host's solution dashboard passes a
drag-to-reorder grid), a per-widget renderer for a host that resolves each
widget in its own query, and an empty state. A consumer re-implementing any part
of the drawing is refused by a gate: `src/components/__tests__/kit.test.ts` in
the frontend.

## Independent validation

Run `go test -race ./pkg/infra/auditmetricstest` from accounts/code for pure
resource authorization tests. Set `AUDIT_METRICS_TEST_DSN` to an **independent,
disposable PostgreSQL database** to execute the real SQL filtering, retry dedupe,
samples, empty/zero and ratio tests. The tests use rolled-back fixtures and a non-owner role with the shipped audit
RLS policy; they never start or manage an application stack. The authorization CI
gate provisions its own PostgreSQL service and requires these tests (a missing
DSN with AUDIT_METRICS_REQUIRE_DB=1 in that gate is an error). Frontend package tests cover
exact catalog names, compilation, unknown outcomes and partial rendering.
