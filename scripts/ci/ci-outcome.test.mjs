import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

const script = resolve(import.meta.dirname, 'ci-outcome.mjs');

function render(report, { summaryFile } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-outcome-'));
  try {
    const path = join(dir, 'report.json');
    writeFileSync(path, JSON.stringify(report));
    const env = { ...process.env };
    delete env.GITHUB_STEP_SUMMARY;
    if (summaryFile) env.GITHUB_STEP_SUMMARY = join(dir, 'summary.md');
    const result = spawnSync(process.execPath, [script, path], { encoding: 'utf8', env });
    return {
      ...result,
      summary: summaryFile ? readFileSync(join(dir, 'summary.md'), 'utf8') : undefined,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const executedTask = {
  resource: 'host/accounts', status: 'passed', duration_ms: 352000,
  cache: { status: 'miss', stored: true },
};
const reusedTask = {
  resource: 'host/frontend', status: 'passed',
  cache: {
    status: 'hit', stored: false,
    reuse: { reference: 'main', run: '42/1', revision: 'abcdef1234567890', recorded_at: new Date().toISOString() },
  },
};

// The split is the whole point: a reused task did not run, and a reader who
// cannot separate it from a verified one cannot tell what a green check covered.
test('a reused task is reported as not run, with the evidence it stood on', () => {
  const { stdout, status } = render({ phase: 'test', tasks: [executedTask, reusedTask] });
  assert.equal(status, 0);
  assert.match(stdout, /\*\*1 executed\*\*, \*\*1 reused\*\*/);
  assert.match(stdout, /executed now[\s\S]*host\/accounts/);
  assert.match(stdout, /NOT run — reused prior evidence[\s\S]*host\/frontend/);
  assert.match(stdout, /main @ 42\/1 \(abcdef12\)/, 'the reused row must name the run that signed it');
  assert.match(stdout, /0m ago/, 'a reader judges reuse by how stale the evidence is');
  assert.doesNotMatch(stdout, /host\/frontend \| passed/, 'a reused task must not read as executed now');
});

// The failure this whole report exists to expose: passing, green, and storing
// nothing, so every later run repeats the work.
test('a passing task that published nothing is called out with its reason', () => {
  const withheld = {
    resource: 'host/store', status: 'passed',
    cache: { status: 'miss', stored: false, reason: 'the resolved agent binary is unbound' },
  };
  const { stdout } = render({ phase: 'test', tasks: [withheld] });
  assert.match(stdout, /Results were not published/);
  assert.match(stdout, /host\/store.*the resolved agent binary is unbound/);
});

// Codefly marks the task `ineligible` but records no sentence for it, so the
// renderer mirrors its eligibility rule and names the specific unbound input.
// This is the real shape from a main run: every service ineligible, agent
// digest empty, nothing publishable, and nothing saying why.
test('an ineligible task names the input that was unbound', () => {
  const ineligible = {
    resource: 'host/accounts', status: 'passed',
    cache: {
      status: 'ineligible', stored: false,
      inputs: {
        environment: 'ubuntu24-X64',
        cli_digest: 'sha256:aa',
        repository_rest_digest: 'sha256:bb',
        agent: { kind: '', publisher: '', name: '', version: '' },
      },
    },
  };
  const { stdout } = render({ phase: 'test', tasks: [ineligible] });
  assert.match(stdout, /Results were not published/);
  assert.match(stdout, /host\/accounts.*the resolved agent binary is unbound/);
});

test('an unbound environment is named ahead of the agent', () => {
  const noEnvironment = {
    resource: 'host/store', status: 'passed',
    cache: { status: 'ineligible', stored: false, inputs: { agent: { digest: '' } } },
  };
  const { stdout } = render({ phase: 'test', tasks: [noEnvironment] });
  assert.match(stdout, /no execution environment identity was declared/);
});

// `identity_only` means reuse was never active for the task — not a refusal,
// so it must not be reported as one.
test('identity_only is not reported as a withheld result', () => {
  const identityOnly = {
    resource: 'host-dev', status: 'passed',
    cache: { status: 'identity_only', stored: false, inputs: { agent: { digest: '' } } },
  };
  const { stdout } = render({ phase: 'verify', tasks: [identityOnly] });
  assert.doesNotMatch(stdout, /Results were not published/);
});

test('a stored task is not mistaken for a withheld one', () => {
  const { stdout } = render({ phase: 'test', tasks: [executedTask] });
  assert.doesNotMatch(stdout, /Results were not published/);
  assert.match(stdout, /1 result\(s\) stored by this run/);
});

test('services outside the plan are reported as untested, with the reason', () => {
  const { stdout } = render({
    phase: 'test',
    tasks: [executedTask],
    not_selected: [{ service: 'host/marketing', reason: 'nothing it depends on changed' }],
  });
  assert.match(stdout, /NOT tested — outside this plan[\s\S]*host\/marketing/);
  assert.match(stdout, /nothing it depends on changed/);
});

// A phase that selected nothing writes no report. That is a normal outcome of
// affected-service scoping, not a failure to announce.
test('a missing report explains itself and does not fail the phase', () => {
  const result = spawnSync(process.execPath, [script, '/nonexistent/report.json'], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /nothing to report/);
});

test('the outcome is written to the GitHub step summary when one is provided', () => {
  const { summary } = render({ phase: 'test', tasks: [reusedTask] }, { summaryFile: true });
  assert.match(summary, /NOT run — reused prior evidence/);
});

test('a legacy PR report gives the recorded decision without guessing the lookup reason', () => {
  const reason = 'results are not published from untrusted reference refs/pull/7/merge';
  const task = { ...executedTask, cache: { status: 'miss', stored: false, status_reason: reason } };
  const { summary } = render({ tasks: [task] }, { summaryFile: true });
  assert.ok(summary.includes('miss (last decision) — ' + reason));
  assert.doesNotMatch(summary, /no verified result|Later runs will repeat/);
});

test('a successful publication preserves the lookup miss and explains no refusal', () => {
  const reason = 'recorded result is stale';
  const task = { ...executedTask, cache: { ...executedTask.cache, status_reason: reason, lookup_reason: reason } };
  const { stdout } = render({ tasks: [task] });
  assert.ok(stdout.includes('miss (lookup) — ' + reason));
  assert.equal(stdout.split(reason).length, 2);
  assert.doesNotMatch(stdout, /Results were not published/);
});

test('lookup and publication failures are separate and cannot break table rows', () => {
  const task = { ...executedTask, cache: {
    status: 'miss', stored: false, lookup_reason: 'read | error\n::warning::oops',
    publication_reason: 'write failed', status_reason: 'write failed',
  } };
  const { stdout } = render({ tasks: [task] });
  assert.match(stdout, /read \\\| error ::warning::oops/);
  assert.match(stdout, /Results were not published[\s\S]*write failed/);
  assert.equal(stdout.split('write failed').length, 2);
});

test('capability skips and fail-fast skips never count as executed, even after a lookup', () => {
  const { stdout } = render({ phases: ['sync', 'drift'], tasks: [
    executedTask,
    { resource: 'skipped-before', status: 'skipped', status_reason: 'fail_fast' },
    { resource: 'skipped-after', status: 'skipped', started_at: '2026-01-01T00:00:00Z',
      status_reason: 'agent_no_sync_capability', cache: { status: 'miss' } },
    { resource: 'waiting', status: 'pending' },
    { resource: 'cancelled-before', status: 'cancelled' },
    { resource: 'cancelled-during', status: 'cancelled', started_at: '2026-01-01T00:00:00Z' },
    { resource: 'failed', status: 'failed' },
  ] });
  assert.match(stdout, /### sync, drift/);
  assert.match(stdout, /3 executed.*0 reused.*4 not run.*7 task/);
  assert.match(stdout, /cancelled-during \| cancelled/);
  assert.match(stdout, /skipped-before.*fail_fast/);
  assert.match(stdout, /skipped-after.*agent_no_sync_capability/);
  assert.doesNotMatch(stdout, /skipped-after.*miss/);
});

test('a recorded ineligibility reason takes precedence over inferred inputs', () => {
  const task = { ...executedTask, cache: {
    status: 'ineligible', stored: false, status_reason: 'this phase depends on independent data',
  } };
  const { stdout } = render({ tasks: [task] });
  assert.match(stdout, /this phase depends on independent data/);
  assert.doesNotMatch(stdout, /unbound|no execution environment/);
});
