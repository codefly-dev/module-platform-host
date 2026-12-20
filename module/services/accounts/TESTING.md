# Accounts test targets

Run commands from `module/services/accounts/code`:

| Target | Command | Runtime services | Dependency readiness budget |
| --- | --- | --- | --- |
| Pure | `go test -tags=pure ./...` | None | None |
| Business database | `go test ./pkg/business` | store, vault | 300s |
| Infra database | `go test ./pkg/infra` | store | 90s |
| Authentication database | `go test ./pkg/auth/pg` | store | 120s |
| Billing database | `go test ./pkg/billing/pg` | store | 120s |
| Redis | `go test ./pkg/redisintegration` | cache, store | 120s |

For a source-inspection gate, use for example
`go test -tags=pure ./pkg/business -run '^TestAuditDurability' -count=1`.
The pure target uses Go build constraints to exclude database test files and
package startup. It includes in-memory unit tests, HTTP fixtures, audit source
inspection and the RLS test-source guard. New database tests that consume the
shared fixtures must declare `//go:build !pure`; otherwise the pure build fails
because those fixtures are unavailable. Do not combine `pure` with `integration`.

The default `go test ./...` and `codefly ci run` retain all existing default tests.
The pure command is an additional fast check, not a replacement release gate.
Database targets also retain their package's pure tests. They serialize setup,
execution and teardown through the existing package lock. Business tests use
Vault for hashing and encrypted credentials. Only the Redis target starts the
`cache` service: it proves the org-membership
cache stack across two instances and the Redis-held revocation, nonce and
rate-limit state against the real server, and runs the codefly.dev/cache
conformance suite (`cachetest.Run` and `RunStack`: every mode the driver's
declaration supports, the named pitfalls, the simulation's fixed seeds) against
the service-redis driver the membership stack shares. Dependency exclusions prevent every
other service from building or starting.

With `go test -v`, database harnesses emit JSON timing records to stderr for
`dependency-setup` and `test-execution`, naming the suite, requested services,
elapsed milliseconds, readiness budget and failure status. A failed dependency
setup emits no execution record. Go compilation precedes these records and
fixture initialization sits between setup and execution. These records do not
claim to measure either. A failed setup record also names the service it is
attributable to, from the per-service readiness Core reports
([Core #476](https://github.com/codefly-dev/core/issues/476)): `pending` lists
the services that had not become ready when the budget ran out, and
`failed_to_start` the ones the flow reported it cannot start. Both are absent
when setup failed before readiness was evaluated.
Keep the Codefly debug log with failures.

### Isolated request-pool qualification

From the repository root, with native PostgreSQL binaries, a Go 1.27 executable
and cached dependencies:

```sh
python3 scripts/qualify-scoped-pools.py \
  --postgres-bin /path/to/postgres/bin --go /path/to/go
```

This extra qualification invokes the public production constructor against a
temporary loopback-only PostgreSQL cluster. It checks verified organization/user
scope and pooled reuse, explicit legacy/control-plane role behavior, rejection of
an old credential by PostgreSQL, token rotation after backend termination, repeated
close and cleanup after failed writer startup. The owner connection uses fixture
trust; application roles must authenticate using SCRAM. The cluster is removed
after the run. No cloud issuer, provider call or deployed transport is exercised.

The test lives in `qualification/scopedpools`, outside the shared integration
package startup. It skips without the runner's explicit disposable-fixture DSN
and is excluded from `pure`; it does not replace the canonical service gate.

## Planner handoff

[`test-targets.json`](./test-targets.json) is a versioned repository catalog of
commands, runtime prerequisites and conservative repository-relative input roots.
Roots ending in `/` include descendants; other roots name exact files. Accounts
source includes its audit registry, generated bindings, fixtures and lockfiles.
Shared proto, migrations/RLS, generators, configuration and topology invalidate
every listed target. Store and Vault implementation changes additionally affect
database targets. Unknown inputs require whole-service verification with its
dependency closure. Compare both reference and candidate inventories, including
removed paths, renamed files, symlink targets and removed dependency edges.

This catalog is **not** a complete Core `TaskInputs` declaration or a CLI plan.
All entries deliberately carry `complete: false`: there are no resolved native
imports, toolchain/plugin identities or protected environment identities here.
It must not enable result reuse or narrow the canonical gate. The Go agent must
advertise suites independently, resolve these application inputs together with
native inputs, and transport them through Core's `Agent.GetEffectiveInputs` v1.
Unknown/legacy discovery retains Core's whole-service fallback.

Coordination contracts:

- [Core #445](https://github.com/codefly-dev/core/issues/445), implemented in
  [Core #455](https://github.com/codefly-dev/core/pull/455), released schema v1 of
  `Agent.GetEffectiveInputs`: a task key is a phase plus a test suite,
  `complete: false` forces conservative selection and bars result reuse, and
  `runtime_services` states only what must be running, never what content a task
  consumes.
- [CLI #611](https://github.com/codefly-dev/cli/issues/611) and
  [CLI #626](https://github.com/codefly-dev/cli/issues/626) are both closed:
  prerequisite scheduling, phase graphs and validated plan execution shipped.
- Released-agent adoption is the remaining blocker. Core's effective-input
  documentation assigns it to `codefly-dev/service-go` and
  `codefly-dev/service-nextjs`, which must implement discovery and
  framework-specific conformance before advertising v1. Until one does, Core
  keeps conservative whole-service behavior.

No provider workflow maintains a second test matrix. Nothing consumes this
catalog yet.

## Database qualification

These package tests exercise the candidate schema. They do not establish full
reference-to-candidate upgrade qualification. That qualification shipped with
[#644](https://github.com/codefly-dev/module-platform-host/issues/644) as
independent required results in the **Base manifest integrity** context, scoped to
migrations, migration runners, store configuration, the managed install baseline,
the store image recipe and the migration gates themselves. [`../store/test-targets.json`](../store/test-targets.json) declares
those two checks as separate planner targets carrying that input scope. A fast
pure result cannot satisfy either result, and no accounts target claims it.

### Reviewed Git branches

Run `go test ./pkg/githubconnector -run TestCreateReviewedBranch` from
`code`. A local HTTP fixture verifies installation token scope, branch
collisions, redirects, unexpected tree or parent IDs and ref readback.
No live repository is required.

Run `go test -tags pure ./pkg/adapters ./pkg/business -run Branch` for
authenticated request handling, decision binding and recovery after a lost
GitHub response. Run `go test ./pkg/infra -run TestReserveBranchCommit` for
the single-use reservation and tenant boundary on a Codefly-managed store.

#### Enabling publication

By default neither operation is mounted in Accounts. The two protected gateway
routes accept a session bearer for the configured organization administrator.
An operator selects one destination in the `github-app` group. Set
`GITHUB_BRANCH_PRIVATE_KEY` to the signing key of a dedicated write App.
Keep the sync App read-only. Configure `GITHUB_BRANCH_BINDING` as one JSON
object with these string fields.

| Fields | Meaning |
| --- | --- |
| `id`, `org_id` | Fresh binding UUID on each grant or rotation and organization UUID |
| `requester`, `reviewer` | Distinct user UUIDs in that organization |
| `app_id`, `installation_id` | Numeric strings for the write App and selected installation |
| `owner`, `repository` | Single repository, with owner separate |
| `base_branch`, `branch_prefix` | Existing base name and allowed new branch namespace ending in a slash |

Use an HTTPS GitHub API origin. The host verifies the installation against the
repository and mints a fresh token narrowed to that repository and contents
write. Select only repositories where proposed branches can safely trigger
automation. Branch creation can run workflows already present on the base.

#### Request, review and callback

See [request and response examples](code/pkg/adapters/testdata/github_branch.json).
The hashes and IDs in that fixture are synthetic.

1. POST the revision and plan as JSON to
   `/v1/datasource/github/branches:request`. A plan overlays 1–256 regular
   UTF-8 files on an exact Git commit, with an 8 MiB combined path and content
   limit. Use simple ASCII paths without hidden segments. Deletions and
   executable mode changes are unsupported. Retain the private plan client-side.
2. The reviewer reads the existing ApprovalReviewService review as themselves.
   Compare the destination, base, proposed tree, source revision and each
   file's SHA-256 against the trusted diff before deciding. The request stores
   digests only. The consumer must verify its source revision independently.
   Echo the returned subject hash in DecideApprovalReview. Approval lasts
   until one hour after submission.
3. As the requester, POST the identical body plus `approval_id` and
   `subject_hash` to `/v1/datasource/github/branches:publish`. The response
   gives the verified commit. The host checks the parent, tree and base branch
   before creating a new ref. GitHub cannot atomically compare a different ref
   during creation. Recheck the base before merging.
4. After a lost response, repeat the exact callback. The host reserves the
   commit in the approval record before attempting ref creation. Once reserved,
   retries only read the ref, even after expiry. A missing or divergent ref
   requires investigation and a new review before any further write.
   Preparation may leave unreferenced Git objects. No callback updates a ref.
