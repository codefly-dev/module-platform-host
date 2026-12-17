# Measurement and SLO runbooks

The alert pack uses these stable runbook identifiers. Never paste event
payloads, credentials, email addresses, message bodies, or unrestricted
provider responses into an incident channel.

## `slo-burn`

1. Identify the journey, window, numerator, denominator, release, and region.
2. Confirm the denominator excludes documented policy rejections rather than
   treating all client errors as availability failures.
3. Correlate the affected request traces with bounded job, provider, and event
   IDs. Compare with the preceding release and unaffected regions.
4. Mitigate by rolling back the responsible release or isolating the failing
   integration. Do not weaken authentication, consent, quota, or schema
   validation.
5. Verify both short and long burn windows recover, then record the lost
   events or commands that require safe replay.

## `jobs`

1. Open `/admin/platform/jobs` and inspect queue depth, oldest ready age,
   attempts, lease recovery, and new dead letters. The surface is payload-free.
2. Compare `saas.jobs.polls`, `saas.jobs.active`, `saas.jobs.completed`, and
   `saas.jobs.duration` for the affected queue. Check worker health and its
   database role before changing concurrency.
3. Restore the dependency or worker first. A provider outage should leave
   product requests healthy while queue age grows.
4. Replay only dead letters after the cause is fixed. Use one stable operator
   idempotency key; replay preserves the source payload and records lineage.
5. Confirm queue age drains, no new terminal failures appear, and logical
   destination counts match distinct source identities.

## `integrations`

1. Separate transport failure, timeout, rate limiting, authentication,
   provider rejection, and invalid local configuration.
2. Use safe provider request IDs and trace IDs to correlate logs. Never log
   authorization headers or response bodies that may contain recipient data.
3. Correct endpoint, credentials, allowlist, or provider health. Respect
   provider retry guidance; do not remove bounded backoff or timeouts.
4. Re-drive eligible dead letters through job operations and verify one
   provider delivery for each logical command.

## `analytics-export`

1. Inspect only the `analytics` queue. Compare depth, oldest ready age, retry
   count, schema rejection codes, idempotency conflicts, terminal failures,
   and worker duration.
2. Validate `PRODUCT_ANALYTICS_MODE`, the regional `POSTHOG_HOST`, project ID,
   capture-key presence, and personal deletion-key presence without printing
   either key. Check the destination status page.
3. A schema reject is not retryable. Compare the event name/version/source,
   allowed properties, and privacy purpose with `registry.json`; correct the
   producer or registry deliberately.
4. Restore the sink and let bounded retries drain. Re-drive terminal provider
   failures with the original event identity after confirming the destination
   deduplicates UUIDs.
5. Reconcile distinct source event UUIDs with distinct delivered UUIDs for the
   affected interval. Record missing, rejected, and duplicate counts.

## `usage-reconciliation`

1. Select one organization, meter, and UTC period under an audited operator
   role. Sum accepted immutable `usage_events` and compare with `usage_totals`.
2. Separate exact retries, rejected quota attempts, late arrivals, and
   provider corrections. Never repair by deleting immutable receipts.
3. If the aggregate is wrong, stop provider reporting for the affected meter,
   apply a reviewed correction or rebuild procedure, and retain an audit trail.
4. Re-send the corrected provider quantity with a stable reconciliation key.
5. Verify source events, aggregate, customer history, entitlement limit, and
   provider quantity agree after the late-arrival window.

## `authorization-denials`

The two authorization instruments accounts exports, both from
`pkg/adapters/grpc_auth_interceptor.go` and both on the meter
`github.com/codefly-dev/module-platform-host/accounts`. They are named here so an
operator — or the cell's alerting, which owns its own rules — can watch them
without reading the service's source.

| Metric | Unit | Labels | Counts |
| --- | --- | --- | --- |
| `saas.accounts.rpc_policy.denied` | calls | `method`, `reason` | every authorization refusal, on both the gRPC and the Connect transport |
| `saas.accounts.rpc_policy.coverage` | calls | `method`, `coverage` | every **admitted** call, classified by how much of its declared floor central admission can enforce (`ok`, `gap`, `unsupported`) |

**The name an alerting rule must target is not the name above.** Accounts
exports over OTLP (`otlpmetricgrpc`), and a rule is written against the
collector's Prometheus-normalised spelling: dots become underscores, and a
monotonic counter gains `_total`. So, exactly:

| OTel instrument | What a promql rule targets |
| --- | --- |
| `saas.accounts.rpc_policy.denied` | **`saas_accounts_rpc_policy_denied_total`** |
| `saas.accounts.rpc_policy.coverage` | **`saas_accounts_rpc_policy_coverage_total`** |

The attributes keep their names as labels: `method` and `reason` on the first,
`method` and `coverage` on the second. This is the same transformation every
other metric in this repository's own alert pack already relies on — compare
`saas.jobs.completed` in this file with `saas_jobs_completed_total` in
`services/accounts/code/pkg/metrics/slo_pack.json`, and `saas.retention.failing`
with `saas_retention_failing`, which keeps no suffix because it is a gauge.

A rule targeting the dotted form, or the undotted form without `_total`, matches
nothing and fires never — which looks exactly like "no denials" and is the one
failure mode an authorization alert cannot afford.

`reason` is a closed set, never an error message — a message carries the
organization and the permission, which would make the label unbounded and put
tenant identifiers in a metrics backend:

| `reason` | The gate that refused |
| --- | --- |
| `admission` | exposure, transport, credential: an unclassified method, a forwarder-written field named twice, a missing internal or module credential, a missing, invalid or expired bearer |
| `impersonation_restricted` | the method is withheld from a session acting as another user |
| `api_key_scope` | an API key reached a method that accepts none, or whose declared scopes it does not cover |
| `central_admission` | the declared org-member/org-admin tenant floor, resolved against the caller's verified organization |
| `handler` | the handler's own `require*` site, after admission admitted the call |

1. A refusal is ordinary traffic — a person asking for what they may not have is
   a denial, not an incident. What is worth alerting on is a *change*: a rate of
   `central_admission` or `api_key_scope` refusals that was near zero and is not,
   on one `method`, which is a caller systematically asking for authority it does
   not hold or a declaration that stopped matching its handler.
2. Correlate with the request log, which carries the organization and the actor
   this metric deliberately does not. Never widen a policy to clear an alert.
3. `coverage` is the other half: `gap` and `unsupported` say which methods the
   central floor still leaves to their handler gates. A method moving from `ok`
   to `gap` means its declaration changed — read it against
   [../AUTHZ.md](../AUTHZ.md) "The central floor beneath the handler gates"
   before concluding anything about traffic.
4. `saas.accounts.rpc_policy.denied` going to **zero** on a method that normally
   refuses is also a signal: with `RBAC_CENTRAL_ENFORCEMENT=shadow` the central
   floor denies nothing, and the boot warning naming that key is the only other
   place that state is visible.

## `retention`

1. Read the accounts `retention` log line `scheduled run failed`. It names each
   failed resource, the step (`load`, `provision`, `policy` or `remove`) and the
   database's error. `saas.retention.failing` is 1 for the same resource and
   step until a run no longer fails it, and carries no record.
2. SQLSTATE 55P03 means retention or audit partition provisioning waited ten
   seconds in all for its locks and gave up, or found the `audit_events` policy
   being changed: nothing was dropped or created. Find the transaction holding
   `audit_events`, one of its partitions or the policy's row in `pg_locks` and
   `pg_stat_activity`. The next run, a day later or at the next restart, tries
   again, and partitions are provisioned three months ahead, so one refusal does
   not stop audit writes.
3. SQLSTATE 55000 means an audit partition retention chose was renamed out of
   its names, or a partition it or provisioning was locking was dropped, while
   it waited for the lock, and nothing was dropped or changed. Look for the
   session renaming or dropping audit partitions; the next run decides again
   from the catalog as it stands.
4. A `policy` failure is a `data_retention_policies` window that is not a
   positive number of days, and SQLSTATE 22023 from the audit drop is a cutoff
   later than the `audit_events` policy allows by the database's clock. Correct
   the policy or the caller; never widen the check.
5. Confirm the next run reports no failure, which clears the alert, and that the
   partitions past the `audit_events` window are gone while the months ahead
   exist.
