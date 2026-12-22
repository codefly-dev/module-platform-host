# CI performance investigation

Target: less than five minutes from workflow creation to the successful release
gate on an ordinary code change, with every existing check retained. Publication
steps are additional. Queue time counts toward the target.

Jobs that use Codefly install the released CLI archive selected in
`scripts/ci/install-codefly.sh`, including the planner; the installer verifies
the paired checksum and retries a reset download. A source candidate builds the
exact CLI commit through its canonical Go installation entrypoint instead:
that adds cold-cache compilation time, is development qualification only, and
the installer rejects it on a release tag.

## Fast feedback and full coverage

Run `make fast` during development. It starts with the repository checks in
`make fast-tree` and runs Accounts with the pure build tag. Neither target
needs Docker or a frontend install. `make deep` exercises the permission
scenarios and the complete pinned host claim and store contracts. Use
`make verify` for the full local gate, which also builds and vets the Go
modules, checks the frontend, generates catalogs and tests the role plan.

On PRs and queue entries, the required Base manifest integrity job checks
frontend inventory membership as soon as Node is ready. The same function
runs in Vitest, which also checks the evidence for each component. This catches
the drift seen [48 minutes into this run](https://github.com/codefly-dev/module-platform-host/actions/runs/50579562113/job/156069625652)
without making the Codefly plan or long tests wait. The entire service test
phase and the separate authority-main suite still block merge under the
[release contract](RELEASE_GATES.md). A change in either authority revision
can affect the outcome independently.

### December 2026 measurements

Across all 38 PR and 16 queue CI runs created December 15 through
[the #1422 queue run](https://github.com/codefly-dev/module-platform-host/actions/runs/50707496587),
the median time to Release gates was 43m24s on 19 successful PR runs and
47m20s on 14 successful queue runs. Test finished last among the underlying
gates 25 times and authority-main eight times. The [#1422 test job](https://github.com/codefly-dev/module-platform-host/actions/runs/50707496587/job/156470841017)
spent 11m32s provisioning and 40m20s executing the quality phase. Accounts
alone took 33m11s, including 22m38s for pinned conformance.

Keep release checks on both events. A future split must partition the CLI's
validated replay, use isolated runners for overlapping service graphs and
require all task results exactly once. The current released CLI pin runs the
full test plan. Never use an incomplete target catalogue, a filtered adapters
run or an untrusted PR artifact to discharge that obligation.

The pinned service test log includes Go test durations. The separate
authority-main job prints JSON timings for passing cases of at least ten
seconds and the package total. Parent durations include child tests. Keep
the package total separate when comparing runs. Test failures, package
diagnostics and the final profile-claim exit status must reach CI.

## September 2026 baseline

Two successful runs sampled on 2026-09-11 UTC:

- [Main run](https://github.com/codefly-dev/module-platform-host/actions/runs/34550580028): 11m00s.
- [Pull request run](https://github.com/codefly-dev/module-platform-host/actions/runs/34551079489): 9m25s.

Durations below come from GitHub job/step timestamps and Codefly phase logs,
not local estimates. Jobs overlap; their durations must not be summed.

| Work | Main | Pull request |
| --- | ---: | ---: |
| Plan job | 30s | 34s |
| Quality job | 613s | 511s |
| Quality disk cleanup | 133s | 27s |
| Quality commands | 451s | 434s |
| Build job | 427s | 360s |
| Build disk cleanup | 86s | 26s |
| Build command | 304s | 298s |
| Supply chain job | 143s | 195s |
| SDK boundary job | 131s | 152s |
| Authorization coverage job | 105s | 106s |

The main quality command ran sequential phase barriers: approximately 57s for
verify/drift, 113s lint, 85s compile, and 187s test, plus command setup. The
test phase itself serialized accounts before gateway before frontend. Accounts
tests consumed about 97s and frontend tests about 81s.

The main build phase lasted 298s after command initialization. Frontend did
not start until 180s into that phase, following accounts and gateway builds.
Frontend then took 118s. The workflow already sets `--jobs 2`; more workers
alone cannot eliminate this ordering. The pinned CLI schedules affected services
through the dependency graph. Docker layers are reused within a job but the
workflow has no cross-run image build cache.

Authorization coverage disabled Go caching and spent 83s in two targeted Go
test commands. SDK boundary also disabled caching and spent 70s compiling the
CLI on the main sample (86s on the PR). The other Codefly jobs restored an
approximately 408 MB Go cache keyed only to the root module's checksum file.

## Changes after the September baseline

1. Fan quality out into four independent phase jobs. Keep the original affected
   selections and fixture, and require every matrix result through the existing
   release aggregate. This removes the sum of phase barriers from the workflow
   critical path. It adds three runner allocations and may increase total
   runner minutes and queue pressure.
2. Replace unconditional deletion of three toolchains with a free-space check.
   Stop deleting once Docker has 12 GiB available; fail if cleanup cannot supply
   it. Only the test quality lane performs this preparation. Full-image builds
   still need a hosted-runner check to confirm this threshold provides enough
   headroom throughout the job.
3. Enable the disabled Go caches and include all independent Go module checksum
   files in the heavy jobs' cache keys. Cache npm downloads across quality
   runners while keeping clean dependency installation owned by each agent.

4. Install the published Linux x64 Codefly binary with a checked-in SHA-256
   digest instead of compiling the same pinned CLI independently in every job.
   The archive digest was checked against the downloaded v0.1.145 release.

5. Replay the planner's own plan in every quality phase and in the build,
   instead of rebuilding a selection from `--changed-file
   module/services/<svc>/service.codefly.yaml`. That reconstruction flattened
   the plan to a service list, discarding the direct/dependent classification
   and the reason each path was selected. The plan is saved as a job artifact;
   each consuming phase gets its own, because a plan binds the exact invocation
   it was built for. A replay cannot widen a run: the CLI rebuilds the plan from
   bounds the consumer supplies independently and refuses one that differs.

Standalone phases start cold and cannot reuse installs or compiler output from
earlier phases in the same run. No tests, audits, SBOMs, image builds, or
release requirements were removed.

## Reusing verified results across runs

The quality phases ask the CLI to stand a task on a previously verified
execution rather than repeat identical work (`--reuse-results`). A record binds
the phase, the service, the working tree, the CLI and agent digests, and the
execution environment — here the runner image — so a hit means the same work on
the same inputs already passed. Anything else (absent, stale, untrusted,
unreadable) executes the task normally; a miss is never an answer.

Only `main` is trusted to certify a result, and the CLI refuses to write one
from any other reference, so a pull request consumes this evidence and can never
seed it. The store is an `actions/cache` entry per phase and runner image, saved
only from `main`: a pull request's cache is scoped to that pull request and
unreadable from anywhere else. The build phase is excluded — it publishes
container images the report does not enumerate, so a hit would release
downstream work against artifacts that are not on the runner.

The workflow enables reuse only with `CODEFLY_CI_RESULT_KEY` and a known
runner image. Without either, every selected task executes normally.
[This run](https://github.com/codefly-dev/module-platform-host/actions/runs/50744382969)
reused two signed results from main. Identical PR and merge-group inputs can
both miss because neither run may publish the first trusted result.

Read the step summary alongside the retained report. A cache miss can
precede a capability skip. Only executed tasks count as fresh work. The
pinned CLI records the last decision in `cache.status_reason`, which can
explain a refused write while leaving the earlier lookup unexplained. When
available, the summary displays `lookup_reason` and `publication_reason`
separately. Count new local records with `cache.stored`. A directory can
contain earlier results, and the cache upload can still fail.

## Native agent and Go caches

[Provisioning](.github/actions/provision-agents/action.yml) builds from
[owner revisions](scripts/ci/agent-sources.tsv). An exact full cache hit
avoids native compilation. On a miss the action can restore the ordered Go
builders separately, so adding a service need not rebuild every compiler.
Only main saves the builder set, before the other agents are installed.
The action compares the restored file checksums with the saved inventory.
Cache scope controls trust. The checksum file detects damage inside a cache
and cannot authenticate its producer. The object-storage gateway is rebuilt
from its pinned source even on a native hit.

The native preparation job starts alongside planning, even on empty plans
because authority-main needs agents. An exact hit only checks availability.
On a miss it builds the agents and the cache action saves them at job exit.
Authority-main, quality, supply chain and build then restore the same key.
An unavailable entry still triggers a local build. Each consumer builds its
own gateway. SDK boundary runs independently to preserve early feedback
and may perform a second cold build. The extra runner and scheduling delay
can increase elapsed time, especially on a warm run.

Test keeps its own Go cache keyed on module checksums and agent pins.
Authorization, lint, compile and supply chain share a key that also covers
service module manifests. The planner, sync-drift and image build do not
use that archive. Sync-drift also skips npm downloads. It previously
[reserved the shared key](https://github.com/codefly-dev/module-platform-host/actions/runs/50732733895/job/156550295644)
with just 7,534 bytes. The authorization commands use `-count=1` so that a
compiler cache cannot satisfy the database checks with old results.

Before shared preparation, eight jobs each built eleven agents on
[the cold PR revision](https://github.com/codefly-dev/module-platform-host/actions/runs/50839290809).
Provisioning consumed 80.45 runner-minutes. On
[the next revision](https://github.com/codefly-dev/module-platform-host/actions/runs/50849989931)
all eight restored the same 409 MB archive and spent 12.77 runner-minutes
provisioning. The test job went from 34m46s to 27m17s. The 1.88 GB test
Go restore took much longer than an empty archive. Measure both transfer
time and compilation before attributing wall-clock savings. Compare full
job and release gate times separately from summed provisioning costs.

## Historical hosted result

One complete hosted run on commit `b0b521e4`,
[run 34553269981](https://github.com/codefly-dev/module-platform-host/actions/runs/34553269981),
succeeded in **6m19s** from workflow creation to the release gate, with every
mandatory gate green. This is a single run, not a repeated benchmark, and it
does not establish cold-versus-warm cache behaviour or the disk peak of a
full-topology build.

| Work | Baseline samples | This run |
| --- | ---: | ---: |
| Combined quality / longest parallel phase | 8m31s-10m13s | 4m50s (test) |
| Quality aggregate | n/a | 2s |
| Build job | 6m00s-7m07s | 5m22s |
| SDK boundary job | 2m11s-2m32s | 55s |
| Authorization coverage job | 1m45s-1m46s | 24s |
| CLI installation | up to 86s compiling | 1-2s download and verify |
| Disk preparation | 26-133s | 0-2s |

The other three quality phases finished well inside the test lane: 1m23s for
verify/sync-drift, 2m04s lint, 2m51s compile. Against the 9m25s and 11m00s
samples above that is roughly 33-43% faster, but the five-minute target is
still unmet. Build was the critical path in that sample.

## September follow-ups for the five-minute target

The September image build took almost five minutes before planning, runner
setup, and the aggregate. Workflow-only cleanup cannot meet the target for the
sampled full build.

1. Change Codefly's generic build scheduler to distinguish runtime dependencies
   from artifact prerequisites. Schedule independently buildable service images
   concurrently while preserving actual artifact prerequisites. Validate this
   in the CLI/Core scheduler tests before adopting a new published version here.
   The measured frontend's 180s wait is the first target.
2. Add supported cross-run BuildKit cache import/export to the generic build
   contract and agents. Cache dependency layers separately from application
   source; preserve cold-cache correctness. Do not implement replacement Docker
   builds in this provider workflow.
3. If standalone tests remain over budget, add supported service sharding with
   isolated runtime dependencies and ports. Keep accounts and frontend's
   dependency-backed tests; do not remove topology locks on a shared runner.

A working budget is 30s planning, 30s setup, at most 210s for the longest parallel
lane, and 15s aggregation/queue allowance: 285s total. This is a target, not a
forecast. Compare warm and cold code-change runs, full-topology runs, and queue
delay separately; require repeated measurements below 300s before claiming the
goal is met. Larger runners are an option if CPU remains limiting after these
changes, but no runner purchase or configuration change is included here.

## Validation

`node --test scripts/ci/release-gates.test.mjs scripts/ci/ci-performance.test.mjs scripts/ci/ci-outcome.test.mjs scripts/ci/host-interface-conformance-main.test.mjs`
checks the complete gate contract, phase selection and failure propagation,
and disk cleanup's sufficient-space, recovery, and exhaustion cases using fake
commands. `node scripts/ci/release-gates.mjs check` validates publication
dependencies and action pins. `actionlint .github/workflows/ci.yml` validates
the provider workflow. The historical hosted result predates the current provisioning and feedback changes.

### Configuration-sensitive test isolation

Gateway configuration tests run with the same workspace values as their CI
service. A fallback test that clears a process value must also reload the SDK
configuration snapshot, then restore it after its environment cleanup. Otherwise
an earlier test can leave the runner's default in the snapshot and mask the
fallback under test. `TestConfiguredAuthenticationAttemptLimit` exercises this
under the runner's configured default as well as a plain local `go test` run.
