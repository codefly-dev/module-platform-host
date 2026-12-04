# Durable inbox/outbox contract

Status: generic foundation, producer path, worker runtime, operations surface,
and the Stripe, outbound-webhook, and email workload migrations ready. What the
queue still owes its handbook stories (`HOST-JOB-*`) is tracked in the
repository's one plan, `docs/PLAN.md` at the repository root.

This contract is product-neutral. Consuming solutions, Codefly, and application
plugins use the same envelope and lifecycle; they identify their own queue,
topic, source, payload schema, and handler without changing the platform state
machine.

A **command** is inbox/outbox to one queue — work a single named consumer must
perform — and is the whole of this contract. A **domain event** is a fact fanned
out to every subscriber; the [EVENTS.md](./EVENTS.md) contract defines it, and
its Postgres transport maps onto this jobs platform (`topic := type`,
`idempotency_key := id`, `ordering := partition_key`). That publish/subscribe
path is live (EVENTS.md phasing P2): a `Publish` writes the event of record into
its producer's transaction, and the `events.relay` worker fans each event out as
one ordinary inbox job per subscription — so a domain-event delivery is a command
on the subscriber's queue, claimed and acked through this same lifecycle.
Cross-module communication is therefore an event publish rather than a
hand-enqueue to another module's queue.

## Sources of truth

1. `services/accounts/proto/saas/jobs/v1/jobs.proto` owns the versioned wire
   vocabulary for directions, scopes, producer requests, structured ordering,
   enqueue outcomes, states, attempts, leases, failures, and transition records.
2. Codefly generates Go and TypeScript types under `saas/jobs/v1`.
3. `services/store/migrations/72_job_platform_contract.up.sql` owns the durable
   PostgreSQL representation and database authority boundary.
4. `services/accounts/code/pkg/jobs/state.go` defines legal transitions using
   the generated enum. Integration tests exhaustively compare that matrix with
   PostgreSQL's transition predicate.
5. `services/accounts/code/pkg/jobs/store.go` and `producer.go` own the
   transport-independent producer/worker interfaces, generated-command
   validation, ordering-key encoding, and request fingerprints.
6. `services/accounts/code/pkg/infra/postgres_job_producer.go` owns
   transaction-aware request and privileged enqueue adapters.
7. `services/accounts/code/pkg/infra/postgres_jobs.go` owns atomic PostgreSQL
   claim, heartbeat, retry, completion, dead-letter, and lease-recovery
   operations.
8. `services/accounts/code/pkg/jobs/worker.go` owns the reusable polling,
   heartbeat, failure-sanitization, metrics, tracing, retry, and shutdown loop.
9. `services/accounts/code/pkg/infra/postgres_job_operations.go` owns the
   payload-free cross-tenant operations projection and audited replay adapter.
10. `services/accounts/proto/saas/billing/v1/jobs.proto` is the first
    workload-owned generated payload contract; it demonstrates how products
    extend the generic envelope without changing its lifecycle vocabulary.
11. `services/accounts/proto/saas/webhooks/v1/jobs.proto` owns the exact-byte
    outbound-webhook workload consumed by the same generic runtime.
12. `services/accounts/proto/saas/notifications/v1/jobs.proto` owns the exact
    rendered transactional-email workload consumed by the generic runtime.

The workload contract is not a public Accounts RPC. Workload-specific services
adapt their payloads internally. Accounts exposes only a super-admin operations
projection whose generated response types cannot contain payload or attributes.

## Envelope model

`job_messages` stores both sides of the transactional-message pattern:

| Field | Contract |
| --- | --- |
| `direction` | `inbox` accepts an external event; `outbox` emits a durable side effect. |
| `scope_kind` | `tenant`, `subject`, or privileged-worker-only `global`. |
| `queue` | Worker pool and concurrency boundary. |
| `topic` | Versioned workload event/command name. |
| `source` | Stable producer identity. |
| `idempotency_key` | Required producer key; unique within direction, scope, queue, and source. |
| `request_fingerprint` | SHA-256 of the validated generated enqueue request; distinguishes an exact retry from conflicting key reuse. |
| `ordering_key` | Optional canonical encoding of a structured namespace and components; strict FIFO is enforced atomically while claiming. |
| `schema_version` | Positive payload schema version. |
| `payload` | Exact bytes, capped at 1 MiB. Larger artifacts live in object storage. |
| `attributes` | Bounded non-payload routing/diagnostic metadata. Never credentials. |
| `replay_of` | Optional immutable link to the terminal source job. |

Identity, routing, scope, payload, maximum attempts, and replay lineage are
immutable. A retry mutates lifecycle fields only. An operator replay creates a
new pending row with a new idempotency key and `replay_of`; it never rewrites
terminal history.

`job_attempts` stores one row per acquired lease. `(job_id, attempt_number)` and
`(job_id, lease_token)` are unique. `job_state_transitions` is append-only and
is written automatically by a security-definer trigger so callers cannot omit
or forge lifecycle history.

## State machine

```text
                 ┌───────────────┐
                 │   canceled    │
                 └──────▲────────┘
                        │
pending ──claim──> processing ──success──> succeeded
   │                    │
   └──cancel────────────┘
                        │
                        ├──retryable failure──> retrying ──claim──┐
                        │                                         │
                        └──permanent/exhausted──> dead_letter     │
                                                                  │
                                      <───────────────────────────┘
```

The exact legal edges are:

| From | To |
| --- | --- |
| `pending` | `processing`, `canceled` |
| `processing` | `retrying`, `succeeded`, `dead_letter` |
| `retrying` | `processing`, `canceled` |

`succeeded`, `dead_letter`, and `canceled` are terminal. Entering `processing`
increments `attempt_count` exactly once and requires owner, UUID fencing token,
expiry, and heartbeat. Leaving it clears all lease fields. Terminal timestamps,
failure metadata, attempt budgets, payload limits, and state version monotonicity
are database constraints rather than worker conventions.

## Authority model

- `app_tenant` has no direct rights on any job relation. Its only capability is
  `EXECUTE` on `enqueue_job_message`. That security-definer operation accepts
  outbox work only and independently verifies that tenant scope matches
  `codefly.current_tenant_id` or subject scope matches `codefly.current_user_id`. Forced
  insert RLS remains defense in depth. Request traffic cannot append global or
  inbox work, inspect payloads, claim, finalize, or write history.
- `app_job_worker` is `NOLOGIN`, `NOINHERIT`, and `BYPASSRLS`. It has only
  `SELECT/INSERT/UPDATE` on messages and attempts plus `SELECT` on transitions.
  It may execute enqueue for global/inbox producers and `replay_job_message`
  for dead-letter recovery, but cannot delete history or access product tables.
- `app_control_plane` has no job relation or lifecycle rights. Its one job
  capability is `EXECUTE` on `enqueue_job_message`, whose dedicated branch
  accepts global outbox work only. This permits a pre-authentication token row
  and its exact email command to commit together without granting payload reads,
  inbox receipt, tenant/subject spoofing, claim, finalization, or replay.
- `app_billing_worker` and `app_webhook_worker` receive no relation or
  enqueue-operation rights on the common platform. Stripe and
  outbound-webhook execution use `app_job_worker`; each product projection role
  is limited to its own product tables.
- The migration owner owns relations and protected trigger functions. Runtime
principals cannot create schema objects, connect directly, create temporary
relations, or assume one another's roles.

## Producer mechanics

`P2-JOB-003` is implemented behind the product-neutral `jobs.Producer`
interface. `EnqueueJobRequest`, `NewJob`, `JobOrderingKey`, and
`EnqueueJobResponse` are Codefly-generated from `saas.jobs.v1`; they are an
internal application contract and do not expose an Accounts RPC or HTTP route.

- Validation happens before a database call. Scope, direction, routing names,
  schema version, payload/attribute bounds, priority, attempt budget, and
  schedule all come from the generated contract.
- An ordering key is structured as a lowercase namespace plus one to eight
  opaque components. Each component is independently encoded with unpadded
  base64url before joining, so component boundaries cannot collide. The final
  database key is capped at 255 bytes and is stable across producers.
- The idempotency fingerprint is SHA-256 over a domain-separated,
  deterministic protobuf encoding of the complete validated enqueue request.
  Reusing the unique producer key with the same fingerprint returns the
  original job ID and `DUPLICATE`; different content returns
  `jobs.ErrIdempotencyConflict` without changing the stored row.
- Request-scoped producers must call `PostgresStore.EnqueueJob` inside the
  existing `WithOrgTx` or `WithUserTx` transaction. A bare context returns
  `jobs.ErrTransactionRequired`, preserving one commit boundary between the
  business mutation and its outbox message. The privileged worker producer
  opens its own short transaction for global or inbox ingestion.
- `enqueue_job_message` performs insert-or-resolve atomically inside PostgreSQL.
  Concurrent exact retries serialize on the unique idempotency index and return
  one inserted row plus the same durable identity to every duplicate caller.
  Absent attributes are persisted as an empty object, never JSON `null`.

Unit and fresh-PostgreSQL tests cover deterministic and collision-free ordering,
semantic fingerprints, exact duplicate resolution, conflicting key reuse,
concurrent retries, organization and subject binding, request direction/global
denial, control-plane global-outbox-only authority, raw-table denial, privileged
inbox enqueue, and rollback with the surrounding business transaction.

## Execution mechanics

`P2-JOB-002` is implemented behind the product-neutral `jobs.Store` interface.
Its inputs are the Codefly-generated `saas.jobs.v1` commands; it does not add an
Accounts RPC, HTTP route, product handler, or consumer-specific dependency.

- A claim is scoped to one queue and one bounded batch. PostgreSQL selects ready
  work with `FOR UPDATE SKIP LOCKED`, transitions each row to `processing`,
  issues a different UUID fencing token per job, and opens the matching attempt
  in the same transaction. The caller receives jobs only after commit.
- `available_at` is authoritative scheduling state. A worker computes
  `retry_at` from its bounded, configurable policy and submits it with a
  generated retry command; the generic store does not bake in product timing.
- A non-empty `ordering_key` is strict FIFO within its queue. A ready job cannot
  pass an older pending, processing, or scheduled-retrying predecessor. Jobs
  without a key retain normal priority and availability ordering.
- Heartbeats and all finalizers match job id, worker id, UUID token, processing
  state, and a lease that is still live according to the database clock. A
  wrong, superseded, or expired token returns `jobs.ErrLeaseLost` without
  mutation. Heartbeats cannot revive expired work.
- Claim polling closes expired attempts as `lease_expired`, then either makes
  the message immediately retryable or dead-letters it when the attempt budget
  is exhausted. A recovered attempt always receives a new token.
- Success, retryable failure, and permanent failure finalize the attempt and
  message together. Retry exhaustion deterministically becomes `dead_letter`;
  no late worker can overwrite that result.

Real-PostgreSQL tests cover unavailable schedules, concurrent replicas,
disjoint claims, unique tokens, strict ordering, heartbeat renewal, wrong and
expired fences, retry timing, attempt ledgers, crash recovery, late finalizers,
permanent failures, and both explicit and lease-expiry budget exhaustion.

## Worker runtime and operations

`P2-JOB-004` adds the reusable `jobs.Worker` above the persistence interface.
It polls one queue, claims bounded batches, runs handlers concurrently, renews
leases, and finalizes only with the current fence. Typed `ProcessingError`
values are the only handler diagnostics allowed into durable history. Arbitrary
errors and panics become stable generic codes, preventing payloads or
credentials from leaking through error text. The worker exposes atomic
process-local counters through generated `JobWorkerMetrics`; durable depth,
age, schedule, dead-letter, and expired-lease counts come from PostgreSQL and
use queue as their only metric dimension.

Every poll and job execution creates a Wool/OpenTelemetry span. Trace metadata
is limited to queue, topic, and job identity; payload, attributes, tenant,
subject, source, and failure text are not labels. `Shutdown(ctx)` stops new
claims, waits for already-claimed handlers, and cancels them only when the
caller's deadline expires. Unfinished work is recovered through lease expiry.

The existing `PlatformAdminService` exposes four generated, confidential,
super-admin operations:

- database-derived queue snapshots;
- seek-paginated payload-free job summaries;
- one job's safe metadata, attempts, and append-only state history;
- idempotent replay of dead-lettered work after mandatory recent MFA.

Replay copies payload and immutable routing fields entirely inside PostgreSQL,
creates a new pending row linked through `replay_of`, and never rewrites its
source. `replay_job_message` is executable only by `app_job_worker`. A
domain-separated deterministic fingerprint resolves exact retries and rejects
changed reuse of the same operator idempotency key. One success audit event is
emitted only when the replay row is first inserted.

The frontend route `/admin/platform/jobs` is cataloged as `super_admin`, mounts
behind a role gate, shows only the generated payload-free model, refreshes queue
health, filters and seek-pages jobs, displays attempt/transition history, and
offers replay only for dead letters. Both the request field and
`Idempotency-Key` transport header use the same browser-generated key.

Worker unit tests run with the race detector and cover success, typed retry and
permanent failure, untyped-error and panic redaction in both durable history and
the log sink, the bounded failure report, the recovered panic value and stack
behind the opt-in, lease loss and deadline shutdown not being reported as
handler failures, heartbeat, and metrics. Fresh-PostgreSQL tests cover
operations snapshots, pagination, lifecycle detail, worker-only replay
authority, exact duplicate, fingerprint conflict, non-dead-letter refusal,
missing jobs, immutable lineage, and server-side payload copying. Each existing
workload migrates independently through a generated payload adapter so moving
one workload does not change the delivery semantics of another.

## Stripe workload adapter

`P2-JOB-005` is the first complete workload migration. The signed public HTTP
endpoint still verifies Stripe's exact raw body before acknowledging delivery,
but now encodes the verified event as the Codefly-generated
`saas.billing.v1.StripeWebhookJob` protobuf. It enqueues one global inbox job
with queue `billing`, topic `stripe.webhook.process`, source `stripe.webhook`,
schema version `1`, Stripe event ID as its idempotency key, and the established
eight-attempt bounded retry policy. Exact retries resolve to the original job;
conflicting reuse of an event ID is rejected without replacing payload bytes.

The generic `jobs.Worker` owns claim, lease heartbeat, retry scheduling,
fencing, terminal state, safe failure history, metrics, traces, replay, and
graceful shutdown. A thin billing handler validates the immutable routing
contract, decodes and validates the generated payload, checks the inner event
ID against the outer idempotency key, and invokes the existing monotonic Stripe
projector. Malformed contracts are permanent safe failures; arbitrary provider
or projection errors remain retryable and are redacted by the worker in durable
history and in its logs alike. A failed handler is reported once, below the
lease-loss and shutdown returns so neither is blamed on the handler, carrying
only the bounded classification: queue, topic, job id, attempt, failure code,
retryable, and panicked. The unredacted cause — arbitrary error text, or a
recovered panic value with its stack — is attached only when a worker is
configured with `UnsafeLogHandlerCause`, which is off by default because a
transport error carries the full target URL including any secret in its path or
query.

Database authority is deliberately split: `app_job_worker` owns durable receipt
and job lifecycle, while `app_billing_worker` can only read billing catalogs and
project subscriptions across tenant RLS. The specialized Stripe queue table,
store methods, polling runtime, migrations, grants, and tests have been removed.
Fresh-PostgreSQL coverage proves signed HTTP receipt through generic enqueue,
claim, generated decoding, handler execution, and `succeeded` lifecycle state,
as well as the absence of the former specialized table.

## Outbound webhook adapter

`P2-JOB-006` moves audit-driven webhook delivery onto the same generic outbox.
`DurableAuditEmitter` inserts the audit event, one immutable delivery-history
row per matching subscription, and one generated `saas.webhooks.v1`
`OutboundWebhookJob` in the same organization transaction. A commit therefore
contains all three records or none. Each job uses queue `webhooks`, topic
`webhook.delivery.send`, source `saas.audit`, schema version `1`, the delivery
UUID as its idempotency key, and a structured `webhook_subscription` ordering
key containing the subscription UUID. Strict generic FIFO preserves per-endpoint
serialization across replicas.

The workload payload contains the delivery, subscription, and stable event
UUIDs, event type, and exact stored JSON bytes. A thin handler validates outer
routing, tenant scope, ordering, generated payload constraints, and equality
with immutable delivery history before invoking the existing SSRF-safe,
Vault-backed signing transport. Successful history projection makes a later
lease-recovery execution a no-op, reducing duplicate sends when generic job
completion is interrupted after projection. Endpoint/network failures update
the customer-visible latest outcome and remain untyped so the generic worker
redacts and retries them; malformed contracts and inactive subscriptions are
safe permanent failures.

`webhook_deliveries` is no longer a queue. It retains only exact request bytes,
latest HTTP outcome, attempt count, and customer-facing timestamps. Claims,
leases, schedules, maximum attempts, retry state, and dead letters exist only
in `job_messages` and its attempt/transition history. The specialized webhook
worker, queue store, lifecycle columns/indexes, and compatibility audit emitter
were removed. Migration 73 converges databases that already applied the older
specialized schema, while fresh installs receive the final shape directly.
Test and replay commands use this same transactional producer and worker path;
no synchronous HTTP executor remains.
`app_webhook_worker` can select subscriptions and delivery history, and update
only outcome/timestamp columns. It cannot rewrite routing or exact payload
bytes and has no generic job or unrelated product authority; `app_job_worker`
has the inverse boundary.

Unit coverage validates routing, exact-byte transmission, retry redaction,
permanent failures, bounded retry timing, already-projected idempotence, and
transactional test/replay enqueue.
Fresh-PostgreSQL coverage runs audit fan-out through generic claim and signed
HTTP delivery, checks product and job terminal state, proves projection/job
role separation, and asserts the specialized lifecycle columns are absent.

## Transactional email adapter

`P2-JOB-007` removes email transport from request and billing business paths.
The Codefly-generated `saas.notifications.v1.EmailDeliveryJob` retains the
validated recipients, sender, reply-to address, subject, exact rendered HTML
and text bodies, and bounded tags. Each command uses queue `notifications`,
topic `notification.email.send`, schema version `1`, and a recipient-digest
ordering key that does not expose an address in job metadata. Only the thin
email job handler invokes a provider.

Template lookup and rendering happen before enqueue. The renderer accepts only
the small `{{variable}}` language, rejects malformed or unresolved variables,
and contextually escapes values inserted into HTML. The rendered result—not a
mutable template reference—is the durable payload, so retries deliver the same
content even if a template changes. Built-in billing templates use the
server-owned subscription-management URL and do not route users to a pricing
page.

A deployment that sends no email says so with `EMAIL_PROVIDER=disabled` in the
`email` configuration group: no outbox and no worker are wired, every request
path treats the missing outbox as "no delivery", and an invitation's accept
link is returned to the administrator who created it (and re-issued by
`IssueInvitationLink`) instead. Outside the local environment an unset
provider and the `log` sink are refused at boot (#973).

Invitation creation and its tenant-scoped email job share the same organization
transaction. A failure to enqueue rolls back the corresponding product row. After Stripe projection, billing
uses the stable Stripe event/template identity to append a second email job;
enqueue failure is returned to the Stripe worker so its original event remains
retryable. Exact duplicate enqueue is accepted without creating another
delivery.

The generic worker owns email claims, leases, heartbeats, bounded retry,
dead-letter state, typed safe failures, OpenTelemetry metrics, tracing, and
shutdown. Provider
idempotency uses the durable job UUID: automatic retries keep the same key,
while an intentional operator replay receives a new provider key and can send
again while preserving the copied exact payload. Provider bodies and arbitrary
errors are never retained in job history.

In-app notifications remain direct durable destination rows with owner-bound
RLS; there is no external side effect to enqueue. Optional writes read and
enforce the recipient's in-app preference in the same user-scoped transaction.
Security notices created by their owning authentication transaction are
mandatory and cannot be disabled. The shared policy also maps optional product,
marketing, and digest email to their typed user settings; existing-account
invitation delivery uses the product decision before appending its email job.
Additional email, Slack, and future-channel fan-out must reuse this platform
rather than introduce another queue.

Unit tests cover generated exact payloads, strict and HTML-safe templates,
retry/permanent provider classification, exact duplicate enqueue, and replay
identity. Fresh-PostgreSQL tests prove tenant and pre-auth authority, atomic
invitation rows, generic worker delivery, exact function ACLs,
and rollback on enqueue failure.

## Product analytics adapter

The analytics workload uses queue `analytics`, topic
`product_event.export`, source `saas.analytics`, schema version `1`, and the
canonical event UUID as its idempotency key. Tenant or subject scope must equal
the validated event envelope. The worker revalidates the registry and payload
identity before calling the no-op, memory, or PostHog sink. Invalid schemas and
idempotency conflicts are permanent safe failures; destination errors follow
the bounded eight-attempt schedule.

The worker exports `saas.jobs.polls`, `saas.jobs.claimed`,
`saas.jobs.active`, `saas.jobs.completed`, and `saas.jobs.duration` through
OpenTelemetry. Queue and bounded result/outcome are the only labels. Durable
queue depth, oldest age, retries, terminal failures, and replay lineage remain
in the generic Postgres operations projection.

## Daily audit archive adapter

The audit archive is the one workload the platform *schedules* rather than
accepts from a request. The host's daily sweep offers every complete UTC day in
a seven-day catch-up window on queue `audit_archive`, topic
`audit.archive.export`, source `saas.audit`, schema version `1`, with the day
itself as the idempotency key; a leased worker exports that day and writes a
receipt. Nothing is offered or run unless `audit-archive/AUDIT_ARCHIVE_URI`
names a destination.

The day being the idempotency key is what makes the sweep safe to run on every
tick for ever: the store admits the first offer of a day and drops every later
one, so a tick after the first costs one refused insert. The window rather than
only yesterday is what makes a host that was down over a weekend archive the
days it missed instead of losing them silently, and it costs nothing because
every day in it is already deduplicated. A day older than the window is an
operator's `ExportAuditLog` to run by hand.

The sweep only enqueues. Exporting inline would hold the daily tick for as long
as the slowest object store takes, and an object-storage outage would then stall
the retention pass that shares the tick.

Failure classification, which is the part worth knowing:

- a store refusal is **retryable**, on a schedule that spends the eight-attempt
  budget over roughly four hours — long enough to outlast an ordinary
  object-store incident, short enough to reach a dead letter the same day;
- a key already present is a **success** with no second receipt. That is the
  second idempotency guard — the one that holds after the job record has been
  reaped — and the first archiving already wrote the receipt, so writing another
  whose digest described bytes this run did not write would be a lie;
- a malformed envelope, a day whose payload and idempotency key disagree, and a
  job whose destination was cleared while it was queued are each **permanent**:
  no amount of retrying makes any of them executable;
- an object written whose receipt could not be recorded is **permanent** too,
  and deliberately so: a retry re-runs the export, meets the create-if-absent
  refusal and returns without a receipt, so retrying cannot repair it. It
  dead-letters where an operator sees it.

What "sealed" means, and does not, is in [../AUTHZ.md](../AUTHZ.md) § "The daily
archive, and what \"sealed\" currently means". Short version: tamper-evident,
not immutable.

## Privacy workflow adapter

Privacy export and deletion run on this platform instead of a detached
goroutine. The workload uses queue `privacy`, topics `privacy.export.run` and
`privacy.deletion.run`, source `saas.privacy`, schema version `1`, the request
UUID as its idempotency key, and a per-subject ordering key so a deletion
cannot interleave with an export of the same person's data. `RequestExport` and
`RequestDeletion` write the `gdpr_requests` row and enqueue its job in the same
subject transaction: an accepted request always has an owner, and a request
whose job cannot be enqueued is not accepted at all. The schema carries that
invariant — a request that can still progress must name a job.

The request row is the product-visible projection of the durable job:
`pending`, `processing`, `retrying` (a retryable failure the platform will
re-lease), `completed`, or `failed` (terminal until an operator replays the
dead-lettered job). Request cancellation is not offered. The API surface
reports `retrying` as processing, because a scheduled retry has not failed
from the subject's point of view. Every transition runs under the control
plane, never under the subject's own identity — a deletion workflow may have
removed that identity before it reports what it did — and no transition failure
is discarded: the job retries instead.

The job's lease token is carried onto the request row. Within one job the
attempt number fences the claim; across jobs — an operator replay produces a new
one, so attempts restart — the claim instead requires that no attempt currently
holds the row, which every ending transition guarantees by clearing the lease.
A worker whose lease expired therefore cannot take the request back from the
attempt that replaced it, cannot record a receipt, and cannot finalize it; it
stops before reaching the adapter. The claim deliberately never consults the
worker's own copy of its job lease expiry: that copy is captured once at claim
time while the heartbeat keeps extending the real lease, so testing against it
would refuse attempts whose lease is very much alive. `app_tenant` holds
select and insert on `gdpr_requests` and no update at all, so request traffic
cannot reach execution state.

### Adapter requirements

`SetPrivacyWorkflow` takes the transactional producer and the adapter together;
leaving either unset keeps the capability unavailable rather than partially
implemented. The starter ships no adapter, so the default runtime accepts no
privacy request. An adapter is responsible for:

- **Dataset and provider inventory.** `RequiredSteps` declares the effects a
  request type must complete. Completion is only reported once every declared
  step carries a durable receipt; an adapter that returns success without them
  is a permanent failure, not a completed request. A dataset or provider with
  no adapter is a missing step, not a silent omission.
- **Replay-safe external effects.** `PrivacyOperation` carries the stable
  logical operation ID (the request UUID) across every attempt.
  `IdempotencyKey(step)` derives a deterministic per-step key to hand the
  provider; `RecordReceipt` durably records what the step produced. An attempt
  that dies between the effect and its receipt repeats the call under the same
  key; one that dies after it skips the step. Receipts are written once and
  survive a lease handover, so a later attempt cannot overwrite the evidence an
  earlier one reported.
- **Retention and legal-hold decisions.** A hold that forbids erasure is a
  permanent `PrivacyFailure`, which parks the request for operator action
  rather than reporting a deletion that did not happen.
- **Partial failure.** `NewPrivacyFailure(code, message, permanent)` classifies
  the outcome: a permanent failure spends no further attempts, anything else is
  retried on the bounded eight-attempt schedule and ends `failed` when the
  budget runs out. That budget is deliberately short — under
  `PrivacyWorkflowMaxRetryBudget` — because requests are ordered per subject, so
  a request stuck in retry blocks every later request from the same person. A
  schedule long enough to outlast a multi-hour outage would park an erasure
  request behind an unrelated export for that whole span, invisibly. Spending
  the budget quickly and dead-lettering into operator replay keeps that window
  bounded.
- **Bounded diagnostics.** Only a declared `PrivacyFailure` reaches durable
  history; every other error becomes a generic retryable diagnostic, because a
  provider error can contain credentials or the personal data being exported.
  Raw provider errors must never be passed through as a failure message.
- **Private artifacts.** An export artifact must live in private storage behind
  authorization bound to the requesting subject, with an expiry the adapter
  supplies alongside the reference. The adapter registers it with
  `RecordArtifact` the moment the object exists and before any further step,
  because that stored reference is the only handle the platform has on it: an
  attempt that dies between creating an artifact and recording it leaves
  personal data nothing will ever delete. The reference therefore survives a
  failed attempt — a `failed` request keeps it so the sweep can still reach the
  object — while remaining pure bookkeeping: only a completed request inside its
  window ever hands a caller a download. `Artifact()` returns what an earlier
  attempt registered so a retry reuses the object instead of producing a second
  copy, and a completed export with no durable artifact is a failure rather than
  a completion. The daily sweep is single-flight across replicas and asks the
  optional `PrivacyArtifactCleaner` — whose deletion must be idempotent — to
  delete the stored object before dropping the reference. A refused cleanup
  leaves that one reference in place for the next sweep without stopping the
  rows behind it, and the sweep reports that it could not finish.

### Recovering pre-durable requests

Migration `124_privacy_durable_execution` moves any `pending` or `processing`
request accepted by the previous implementation to `failed` with failure code
`privacy.pre_durable_request`. Those requests have no job, so no worker would
ever claim them, and whether their adapter already produced an external effect
is unknown. They are deliberately **not** replayed: an operator reviews each
one — against the adapter's own provider records for the deletion case — and
has the subject submit a fresh request where re-running is the right answer.

### Assigning shared workload consumers

A worker presents its projected workload credential to the workload listener's
`POST /modules/_work-context` with its prefix and queue. Accounts checks the
workload, the queue grant and installation consent, then selects an organization
from eligible ready work. A successful idle poll returns HTTP 204. A selection
returns the queue, organization, expiry and signed module Work Context. The
worker uses this assignment through claim, heartbeat and settlement. Each batch
asks for its own assignment. An explicit organization and a queue are mutually
exclusive.

Historical global datasource deliveries carry an organization attribute.
Assignment and claim both require their source to exist in that organization.
Producer and consumer stamps are checked independently. A dedicated worker's
tenant pin further restricts which organizations it can receive.
