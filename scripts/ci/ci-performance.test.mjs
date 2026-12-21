import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { promisify } from 'node:util';
import test from 'node:test';
import { parseWorkflowYaml } from './workflow-yaml.mjs';

const root = join(import.meta.dirname, '../..');
const workflow = parseWorkflowYaml(readFileSync(join(root, '.github/workflows/ci.yml'), 'utf8'));

test('the CLI installer retries resets, verifies downloads, and fails after exhausting retries', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ci-cli-'));
  let attempts = 0;
  let outcome = 'recover';
  const server = createServer((request, response) => {
    attempts++;
    if (outcome === 'fail' || (outcome === 'recover' && attempts === 1)) {
      request.socket.resetAndDestroy();
      return;
    }
    response.end(readFileSync(join(dir, 'fixture.tar.gz')));
  });
  try {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    writeFileSync(join(dir, 'codefly'), '#!/bin/sh\necho fixture\n');
    const archive = join(dir, 'fixture.tar.gz');
    assert.equal(spawnSync('tar', ['-czf', archive, '-C', dir, 'codefly']).status, 0);
    const digest = createHash('sha256').update(readFileSync(archive)).digest('hex');
    const installer = readFileSync(join(root, 'scripts/ci/install-codefly.sh'), 'utf8');
    writeFileSync(join(dir, 'installer.sh'), installer
      .replace(/checksum=[a-f0-9]{64}/g, `checksum=${digest}`)
      .replace('https://github.com/codefly-dev/cli/releases/download/v${version}/${archive}', `http://127.0.0.1:${server.address().port}/archive`));
    writeFileSync(join(dir, 'uname'), '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n', { mode: 0o755 });
    const pathFile = join(dir, 'github-path');
    const env = { ...process.env, CODEFLY_VERSION: '0.1.185', PATH: `${dir}:${process.env.PATH}`, RUNNER_TEMP: dir, GITHUB_PATH: pathFile, NO_PROXY: '127.0.0.1', no_proxy: '127.0.0.1' };
    const runInstaller = () => promisify(execFile)('bash', [join(dir, 'installer.sh')], { env, encoding: 'utf8', timeout: 30000 });
    await runInstaller();
    assert.equal(attempts, 2);
    assert.equal(readFileSync(join(dir, 'codefly-bin/codefly'), 'utf8'), '#!/bin/sh\necho fixture\n');
    assert.equal(readFileSync(pathFile, 'utf8'), `${dir}/codefly-bin\n`);
    writeFileSync(pathFile, '');
    outcome = 'corrupt';
    attempts = 0;
    writeFileSync(archive, 'corrupt download');
    await assert.rejects(runInstaller(), { code: 1 });
    assert.equal(attempts, 1);
    assert.equal(readFileSync(pathFile, 'utf8'), '');
    outcome = 'fail';
    attempts = 0;
    await assert.rejects(runInstaller(), { code: 56 });
    assert.equal(attempts, 4);
    assert.equal(readFileSync(pathFile, 'utf8'), '');
  } finally {
    await new Promise(resolve => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

// Declared here as well as in `scripts/ci/install-codefly.sh` on purpose: the
// duplicate is the friction that makes moving the pin a deliberate edit in both
// places, and it is what caught this branch moving the installer to 0.1.179
// while this constant still said 0.1.171. Deriving it from the installer would
// make the second assertion below tautological and lose that.
const DEFAULT_CODEFLY_VERSION = '0.1.272';
const HISTORICAL_CANDIDATE_VERSION = '0.1.261-dev.b330293df977';
const HISTORICAL_SOURCE_VERSION = 'source-5234ce248b092edf1138a16ec4140dfbc8745522';

test('source qualification installs the exact owner commit and never falls back or releases it', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ci-cli-source-'));
  try {
    writeFileSync(join(dir, 'uname'), '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n', { mode: 0o755 });
    writeFileSync(join(dir, 'go'), '#!/bin/sh\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/go-args"\nprintf "%s\\n" "$GOWORK" "$GOBIN" > "$RUNNER_TEMP/go-env"\nexit "${TEST_GO_EXIT:-0}"\n', { mode: 0o755 });
    const pathFile = join(dir, 'github-path');
    const env = { ...process.env, PATH: `${dir}:${process.env.PATH}`, CODEFLY_VERSION: HISTORICAL_SOURCE_VERSION,
      RUNNER_TEMP: dir, GITHUB_PATH: pathFile, GITHUB_REF: 'refs/pull/1/merge' };
    const run = overrides => spawnSync('bash', [join(root, 'scripts/ci/install-codefly.sh')], {
      encoding: 'utf8', env: { ...env, ...overrides },
    });
    const success = run({});
    assert.equal(success.status, 0, success.stderr);
    assert.ok(readFileSync(join(dir, 'go-args'), 'utf8').includes(`github.com/codefly-dev/cli/cmd/codefly@${HISTORICAL_SOURCE_VERSION.slice(7)}\n`));
    assert.equal(readFileSync(join(dir, 'go-env'), 'utf8'), `off\n${dir}/codefly-bin\n`);
    assert.equal(readFileSync(pathFile, 'utf8'), `${dir}/codefly-bin\n`);
    const candidate = run({ CODEFLY_VERSION: HISTORICAL_CANDIDATE_VERSION });
    assert.equal(candidate.status, 0, candidate.stderr);
    const args = readFileSync(join(dir, 'go-args'), 'utf8');
    assert.ok(args.includes('github.com/codefly-dev/cli/cmd/codefly@b330293df97740841039522805a4a91e1ee3094c'));
    assert.ok(args.includes('cliupdate.version=' + HISTORICAL_CANDIDATE_VERSION));
    assert.ok(args.includes('cliupdate.commit=b330293df97740841039522805a4a91e1ee3094c'));
    assert.match(args, /cliupdate\.buildDate=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z/);
    writeFileSync(pathFile, '');
    assert.notEqual(run({ TEST_GO_EXIT: '1' }).status, 0);
    assert.equal(readFileSync(pathFile, 'utf8'), '', 'failed source build installs no fallback');
    assert.notEqual(run({ CODEFLY_VERSION: 'source-' + '0'.repeat(40) }).status, 0);
    const release = run({ GITHUB_REF: 'refs/tags/v0.0.999' });
    assert.notEqual(release.status, 0);
    assert.match(release.stderr, /qualified released Codefly pin/);
    assert.equal(readFileSync(pathFile, 'utf8'), '');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The planner's selection and every phase's execution must come from one
// CLI: the plan-only 0.1.151 override (#743) existed while the published
// agent fleet predated that release's runtime, and a split lets the planner
// select on rules a phase does not enforce.
function assertEveryJobUsesTheDefaultCodefly(candidateWorkflow) {
  const installs = Object.entries(candidateWorkflow.jobs).flatMap(([jobName, job]) =>
    (job.steps ?? [])
      .filter(step => step.run === 'bash scripts/ci/install-codefly.sh')
      .map(step => ({
        jobName,
        version: step.env?.CODEFLY_VERSION
          ?? job.env?.CODEFLY_VERSION
          ?? candidateWorkflow.env?.CODEFLY_VERSION
          ?? DEFAULT_CODEFLY_VERSION,
      })),
  );
  assert.ok(installs.length > 1);
  assert.deepEqual(installs.filter(install => install.version !== DEFAULT_CODEFLY_VERSION), []);
}

test('every Codefly job installs the one pinned CLI', () => {
  assertEveryJobUsesTheDefaultCodefly(workflow);
  const installer = readFileSync(join(root, 'scripts/ci/install-codefly.sh'), 'utf8');
  assert.match(installer, new RegExp(`CODEFLY_VERSION:-${DEFAULT_CODEFLY_VERSION.replaceAll('.', '\\.')}`));
});

// `--all` widens the service selection; it establishes no integrity inputs. A
// run given neither `--base` nor `--changed-file` plans with an integrity error
// and every phase behind a verify refuses, so forcing the full graph — which an
// image-contract change does — must still carry its change bounds.
test('every Codefly selection passes its change bounds, however wide the selection', () => {
  // Run the selection block itself rather than reading it: the bug this guards
  // put `--base` in the `else` of the `--all` branch, which any assertion over
  // the whole script's text still matches.
  const block = run => {
    const start = run.indexOf('selection_args=(--head');
    assert.notEqual(start, -1);
    const end = run.indexOf('\n\n', start);
    return run.slice(start, end === -1 ? undefined : end);
  };
  const args = (script, env) => {
    const shell = spawnSync('bash', ['-euo', 'pipefail', '-c', `${script}\nprintf '%s\\n' "\${selection_args[@]}"`],
      { encoding: 'utf8', env: { ...process.env, ...env } });
    assert.equal(shell.status, 0, shell.stderr);
    return shell.stdout.trim().split('\n');
  };
  const selections = Object.entries(workflow.jobs).flatMap(([jobName, job]) =>
    (job.steps ?? []).filter(step => (step.run ?? '').includes('selection_args=(--head'))
      .map(step => ({ jobName, run: step.run })));
  assert.deepEqual(selections.map(selection => selection.jobName).sort(),
    ['codefly-build', 'codefly-plan', 'codefly-quality-phases', 'codefly-supply-chain']);

  const head = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4';
  const base = 'da39a3ee5e6b4b0d3255bfef95601890afd80709';
  for (const { jobName, run } of selections.filter(selection => selection.jobName !== 'codefly-plan')) {
    for (const all of ['true', 'false']) {
      const resolved = args(block(run), { GITHUB_SHA: head, SELECTION_ALL: all, CODEFLY_BASE: base });
      assert.ok(resolved.includes('--base') && resolved.includes(base), `${jobName} (all=${all}) must pass its change bounds`);
      assert.equal(resolved.includes('--all'), all === 'true', `${jobName} (all=${all}) selection width`);
    }
    // A release tag reaches these jobs with whatever base the planner resolved;
    // an empty one must not become a `--base ''` the CLI cannot parse.
    const tagged = args(block(run), { GITHUB_SHA: head, SELECTION_ALL: 'true', CODEFLY_BASE: '' });
    assert.deepEqual(tagged, ['--head', head, '--all'], `${jobName} on a tag`);
  }

  // The fan-out jobs consume the planner's base verbatim rather than deciding
  // for themselves, so the fallback for a tag lives in the planner alone.
  const plan = workflow.jobs['codefly-plan'].steps.find(step => (step.run ?? '').includes('codefly ci plan'));
  assert.match(plan.run, /base="\$\(git rev-parse --verify --quiet "\$\{GITHUB_SHA\}\^"/);
  assert.match(plan.run, /integrity_error/);
});

test('the planner checks the whole topology for build image changes and refuses a failed diff', () => {
  const { run } = workflow.jobs['codefly-plan'].steps.find(step => (step.run ?? '').includes('codefly ci plan'));
  const selection = run.slice(run.indexOf('release_tag=false'), run.indexOf('plan_json='));
  for (const [diff, expected] of [['unchanged', 'false'], ['changed', 'true'], ['failed', null]]) {
    const result = spawnSync('bash', ['-euo', 'pipefail', '-c', `
      git() {
        case "$DIFF" in
          unchanged) return 0 ;;
          changed) echo scripts/ci/build-images.json ;;
          failed) return 128 ;;
        esac
      }
      ${selection}
      echo "$all"
    `], {
      encoding: 'utf8',
      env: { ...process.env, GITHUB_REF: 'refs/heads/test', GITHUB_SHA: 'head', CODEFLY_BASE: 'base', DIFF: diff },
    });
    if (expected === null) assert.notEqual(result.status, 0);
    else {
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout.trim(), expected);
    }
  }
});

test('the CLI scope guard includes inherited workflow and job environments', () => {
  const workflowOverride = structuredClone(workflow);
  workflowOverride.env = { ...workflowOverride.env, CODEFLY_VERSION: '0.1.151' };
  assert.throws(() => assertEveryJobUsesTheDefaultCodefly(workflowOverride), assert.AssertionError);

  const jobOverride = structuredClone(workflow);
  jobOverride.jobs['codefly-plan'].env = {
    ...jobOverride.jobs['codefly-plan'].env,
    CODEFLY_VERSION: '0.1.151',
  };
  assert.throws(() => assertEveryJobUsesTheDefaultCodefly(jobOverride), assert.AssertionError);
});

test('the CLI installer rejects versions outside its checksum allowlist', () => {
  const result = spawnSync('bash', [join(root, 'scripts/ci/install-codefly.sh')], {
    encoding: 'utf8',
    env: { ...process.env, CODEFLY_VERSION: '0.1.999' },
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Unsupported Codefly CI version: 0\.1\.999/);
});

test('the required Codefly quality check accepts only a successful phase matrix', () => {
  const gate = workflow.jobs['codefly-quality'];
  assert.equal(gate.name, 'Codefly quality');
  assert.ok(gate.needs.includes('codefly-quality-phases'));
  assert.ok(gate.if.includes('!cancelled()'));
  assert.equal(gate.steps[0].env.QUALITY_RESULT, '${{ needs.codefly-quality-phases.result }}');
  for (const outcome of ['success', 'failure', 'cancelled', 'skipped', '']) {
    const result = spawnSync('bash', ['-e', '-c', gate.steps[0].run], {
      env: { ...process.env, QUALITY_RESULT: outcome },
    });
    assert.equal(result.status === 0, outcome === 'success');
  }
});

const qualityPhaseScript = () =>
  workflow.jobs['codefly-quality-phases'].steps.find(step => step.name === 'Run quality phase').run;

// Runs a phase's command with `codefly` stubbed to echo its arguments, so the
// assertions below are about the invocation the runner would really make.
function runQualityPhase(phase, environment = {}) {
  const result = spawnSync('bash', ['-e', '-c', `codefly() { printf '%s\\n' "$*"; };\n${qualityPhaseScript()}`], {
    encoding: 'utf8',
    env: {
      ...process.env,
      CI_PHASE: phase,
      SELECTION_ALL: 'false',
      CODEFLY_BASE: 'base',
      GITHUB_SHA: 'head',
      RUNNER_TEMP: '/runner-temp',
      CODEFLY_CI_RESULT_KEY: '',
      ...environment,
    },
  });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

// Reconstructing the selection from `--changed-file module/services/<svc>/…`
// flattened the plan to a service list, discarding the direct/dependent
// classification and the reason each path was selected. Every phase now replays
// the plan the planner published, under bounds it supplies independently.
test('every quality phase replays the plan published for its own invocation', () => {
  const job = workflow.jobs['codefly-quality-phases'];
  assert.deepEqual(job.strategy.matrix.phase, ['sync-drift', 'lint', 'compile', 'test']);
  assert.equal(job.strategy['fail-fast'], 'false');
  for (const phase of job.strategy.matrix.phase) {
    const id = phase.replaceAll(',', '-');
    assert.deepEqual(runQualityPhase(phase).split('\n'), [
      `ci run --head head --base base --plan /runner-temp/ci-plan/${id}.json --phase ${phase} --output .codefly/ci/${id}`
        // Only the test phase asks the agents for a longer budget: the host
        // suite's forty-minute ceiling is cut at the Go agent's thirty otherwise.
        + (phase === 'test' ? ' --test-timeout 45m --temporary-ports' : ''),
    ]);
  }
});

// A plan binds the exact invocation it was built for, so a phase whose plan the
// planner never published fails on a missing file, in a job that reads as if the
// phase itself broke.
test('the planner publishes a replay plan for every phase that replays one', () => {
  const planStep = workflow.jobs['codefly-plan'].steps.find(step => (step.run ?? '').includes('codefly ci plan'));
  const emission = planStep.run.slice(planStep.run.indexOf('plan_phases=('));
  assert.notEqual(planStep.run.indexOf('plan_phases=('), -1);
  const temporary = mkdtempSync(join(tmpdir(), 'ci-plan-'));
  try {
    const result = spawnSync('bash', ['-euo', 'pipefail', '-c',
      `codefly() { printf '%s\\n' "$*"; }\nselection_args=(--head head --base base)\n${emission}`], {
      encoding: 'utf8',
      env: { ...process.env, RUNNER_TEMP: temporary },
    });
    assert.equal(result.status, 0, result.stderr);

    // Read what each consumer actually asks for rather than restating it here:
    // a guard that only checks the planner's side passes while a renamed plan
    // fails at runtime on a missing file.
    const requested = Object.values(workflow.jobs).flatMap(job => (job.steps ?? []).flatMap(step =>
      [...(step.run ?? '').matchAll(/--plan "\$\{RUNNER_TEMP\}\/ci-plan\/([^"]+)"/g)]
        .map(match => match[1])));
    const phaseIds = workflow.jobs['codefly-quality-phases'].strategy.matrix.phase
      .map(phase => phase.replaceAll(',', '-'));
    // The quality matrix asks for its plan through ${CI_PHASE//,/-}; the build
    // names its own. Both must resolve to a file the planner published.
    assert.deepEqual(requested.sort(), ['${CI_PHASE//,/-}.json', 'build.json']);

    const published = readdirSync(join(temporary, 'ci-plan')).sort();
    const replayed = [...phaseIds, 'build'].map(id => `${id}.json`).sort();
    assert.deepEqual(published, replayed);

    // Each plan is built for the phase it is named after, and bound to the same
    // selection the planner resolved — a plan built for another phase, or under
    // other bounds, is refused at replay rather than silently narrowing the run.
    for (const id of replayed) {
      const emitted = readFileSync(join(temporary, 'ci-plan', id), 'utf8').trim();
      assert.equal(emitted, `ci plan --head head --base base --format json --replay --phase ${id.replace('.json', '')}`);
    }
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

// A record certifies a past success to a later run, so reuse is authenticated:
// without the signing key the CLI refuses outright, which would fail every fork
// pull request — GitHub gives those no secrets — rather than just execute.
test('results are reused only under a signing key, and only main is trusted to certify them', () => {
  const withoutKey = runQualityPhase('lint');
  assert.ok(!withoutKey.includes('--reuse'), withoutKey);

  // An unidentifiable execution environment disables reuse rather than matching
  // records against a placeholder identity two different machines would share.
  const withoutEnvironment = runQualityPhase('lint', { CODEFLY_CI_RESULT_KEY: 'key', CODEFLY_CI_REUSE_ENVIRONMENT: '' });
  assert.ok(!withoutEnvironment.includes('--reuse'), withoutEnvironment);

  const reused = runQualityPhase('lint', {
    CODEFLY_CI_RESULT_KEY: 'key',
    CODEFLY_CI_REUSE_ENVIRONMENT: 'image',
    GITHUB_REF_NAME: '748/merge',
    GITHUB_RUN_ID: '42',
    GITHUB_RUN_ATTEMPT: '1',
  });
  assert.ok(reused.includes('--reuse-results'), reused);
  assert.ok(reused.includes('--reuse-trusted-reference main'), reused);
  assert.ok(reused.includes('--reuse-environment image'), reused);
  // Published under this run's own reference, which is not the trusted one, so
  // the CLI consumes main's evidence here and refuses to write any.
  assert.ok(reused.includes('--reuse-reference 748/merge'), reused);
  assert.ok(reused.includes('--reuse-run 42/1'), reused);
  // Unchanged by reuse: the bounds and the plan still decide what runs.
  assert.ok(reused.startsWith('ci run --head head --base base --plan /runner-temp/ci-plan/lint.json'), reused);

  const save = workflow.jobs['codefly-quality-phases'].steps.find(step => step.name === 'Save verified CI results');
  assert.match(save.if, /github\.ref == 'refs\/heads\/main'/);
  assert.match(save.if, /steps\.reuse\.outputs\.enabled == 'true'/);
  // A failing phase has already published records for the services that passed.
  // Dropping the save on failure would discard them and make every run after a
  // red main re-execute verified work; `always()` would instead save from a
  // cancelled run, whose store is incomplete at an arbitrary point.
  assert.match(save.if, /!cancelled\(\)/);
  assert.ok(!/always\(\)/.test(save.if), save.if);
  // actions/cache rejects a key containing a comma; CI_PHASE_ID is the phase list with
  // commas replaced, so a multi-phase matrix entry can never leak one into the key.
  const restore = workflow.jobs['codefly-quality-phases'].steps.find(step => step.name === 'Restore verified CI results');
  for (const step of [save, restore]) {
    assert.ok(!step.with.key.includes(','), step.with.key);
    assert.ok(step.with.key.includes('env.CI_PHASE_ID'), step.with.key);
    assert.ok(step.with.key.includes('env.CODEFLY_CI_REUSE_ENVIRONMENT'), step.with.key);
  }
});

test('a failing quality command still fails its matrix job', () => {
  const script = workflow.jobs['codefly-quality-phases'].steps.find(step => step.name === 'Run quality phase').run;
  for (const phase of ['sync-drift', 'lint', 'compile', 'test']) {
    const result = spawnSync('bash', ['-e', '-c', `codefly() { return 17; };\n${script}`], {
      env: { ...process.env, CI_PHASE: phase, SELECTION_ALL: 'true', GITHUB_SHA: 'head', AFFECTED_SERVICES: 'frontend' },
    });
    assert.equal(result.status, 17);
  }
});

test('the test job owns a Go cache distinct from sync-drift and other early finishers', () => {
  const setup = workflow.jobs['codefly-quality-phases'].steps.find(step => step.uses?.startsWith('actions/setup-go@'));
  const pins = 'scripts/ci/agent-sources.tsv';
  const paths = setup.with['cache-dependency-path'].trim().split('\n');
  assert.deepEqual(paths, [
    'go.sum', 'module/tools/go.sum', 'module/services/*/code/go.sum',
    "${{ matrix.phase == 'test' && 'scripts/ci/agent-sources.tsv' || 'module/services/*/code/go.mod' }}",
  ]);
  for (const [name, job] of Object.entries(workflow.jobs)) {
    for (const step of job.steps ?? []) {
      if (step !== setup && step.uses?.startsWith('actions/setup-go@')) {
        assert.ok(!step.with?.['cache-dependency-path']?.includes(pins), name);
      }
    }
  }
});

test('only jobs that use Go or npm caches compete to fill them', () => {
  const go = name => workflow.jobs[name].steps.find(step => step.uses?.startsWith('actions/setup-go@')).with;
  for (const job of ['codefly-plan', 'codefly-build', 'native-agents']) {
    assert.equal(go(job).cache, 'false', job);
  }
  const quality = go('codefly-quality-phases');
  assert.equal(quality.cache, "${{ matrix.phase != 'sync-drift' }}");
  for (const job of ['authz-coverage', 'codefly-supply-chain']) {
    const shared = quality['cache-dependency-path'].trim().replace(/\$\{\{.*\}\}/, 'module/services/*/code/go.mod');
    assert.equal(go(job)['cache-dependency-path'].trim(), shared);
  }
  const npm = workflow.jobs['codefly-quality-phases'].steps.find(step => step.with?.path === '~/.npm');
  assert.equal(npm.if, "matrix.phase != 'sync-drift'");
});

test('prepare native agents alongside planning without delaying SDK checks', () => {
  const jobs = workflow.jobs;
  const prepare = jobs['native-agents'];
  for (const job of [prepare, jobs['codefly-plan'], jobs['sdk-boundary']]) assert.equal(job.needs, undefined);
  assert.equal(prepare.if, undefined, 'authority needs native agents even for an empty plan');
  assert.equal(jobs['host-interface-conformance'].needs, 'native-agents');
  for (const job of ['codefly-quality-phases', 'codefly-supply-chain', 'codefly-build']) {
    assert.deepEqual(jobs[job].needs, ['codefly-plan', 'native-agents']);
  }
  for (const job of Object.values(jobs)) {
    const provision = job.steps?.find(step => step.uses === './.github/actions/provision-agents');
    if (provision) assert.equal(provision.with?.['prepare-only'], job === prepare ? 'true' : undefined);
  }
});

test('service jobs build the exact v1 agents and the planner stays independent', () => {
  const jobs = Object.entries(workflow.jobs).filter(([, job]) =>
    job.steps?.some(step => step.uses === './.github/actions/provision-agents'));
  assert.deepEqual(jobs.map(([name]) => name).sort(), [
    'codefly-build', 'codefly-quality-phases', 'codefly-supply-chain', 'host-interface-conformance', 'native-agents', 'sdk-boundary',
  ]);
  const action = parseWorkflowYaml(readFileSync(join(root, '.github/actions/provision-agents/action.yml'), 'utf8'));
  const cache = action.runs.steps.find(step => step.uses?.startsWith('actions/cache@'));
  assert.equal(action.inputs['prepare-only'].default, 'false');
  assert.equal(cache.with['lookup-only'], "${{ inputs.prepare-only == 'true' }}");
  assert.ok(cache.with.key.includes('scripts/ci/agent-sources.tsv'));
  assert.equal(cache.with['restore-keys'], undefined);
  const pins = readFileSync(join(root, 'scripts/ci/agent-sources.tsv'), 'utf8').trim().split('\n').map(row => row.split('\t'));
  assert.equal(pins[0][0], 'codefly-dev/service-go');
  for (const [name, version, revision] of pins) {
    assert.match(revision, /^[a-f0-9]{40}$/, name);
    assert.match(version, /^\d+\.\d+\.\d+$/, name);
  }
  const versions = new Map(pins.map(([repo, version]) => [repo.split('/service-')[1], version]));
  for (const directory of ['module', 'modules/audit-warehouse']) {
    const module = parseWorkflowYaml(readFileSync(join(root, directory, 'module.codefly.yaml'), 'utf8'));
    for (const { name: service } of module.services) {
      const manifest = parseWorkflowYaml(readFileSync(join(root, directory, 'services', service, 'service.codefly.yaml'), 'utf8'));
      assert.equal(versions.get(manifest.agent.name), manifest.agent.version, service);
    }
  }
});

test('only main seeds an exact builder cache before any dependent agent is installed', () => {
  const { runs: { steps } } = parseWorkflowYaml(readFileSync(join(root, '.github/actions/provision-agents/action.yml'), 'utf8'));
  const full = steps.find(step => step.id === 'agents');
  const restore = steps.find(step => step.id === 'builders');
  const save = steps.find(step => step.uses?.startsWith('actions/cache/save@'));
  const bootstrap = steps.find(step => step.env?.AGENT_CACHE_HIT === '${{ steps.builders.outputs.cache-hit }}');
  const services = steps.find(step => step.env?.GO_BUILDERS_READY === 'true');
  assert.deepEqual(steps.slice(1), [full, restore, bootstrap, save, services]);
  for (const cache of [full, restore]) {
    for (const input of ['runner.os', 'runner.arch', 'steps.inputs.outputs.go', 'install-codefly.sh', 'provision-agents.sh', 'provision-agents/action.yml']) {
      assert.ok(cache.with.key.includes(input), input);
    }
    assert.equal(cache.with['restore-keys'], undefined);
  }
  assert.ok(restore.with.key.includes('steps.inputs.outputs.builders'));
  assert.equal(restore.if, "steps.agents.outputs.cache-hit != 'true'");
  assert.equal(bootstrap.if, restore.if);
  assert.equal(save.if, "github.ref == 'refs/heads/main' && steps.agents.outputs.cache-hit != 'true' && steps.builders.outputs.cache-hit != 'true'");
  assert.equal(save.with.key, '${{ steps.builders.outputs.cache-primary-key }}');
  assert.equal(save.with.path, restore.with.path);
  assert.equal(services.if, "inputs.prepare-only != 'true' || steps.agents.outputs.cache-hit != 'true'");
  assert.equal(services.env.PREPARE_ONLY, '${{ inputs.prepare-only }}');
  assert.equal(services.env.AGENT_CACHE_HIT, '${{ steps.agents.outputs.cache-hit }}');
});

test('bootstrap and restore the same ordered builders, always building the pinned gateway', () => {
  const { runs: { steps } } = parseWorkflowYaml(readFileSync(join(root, '.github/actions/provision-agents/action.yml'), 'utf8'));
  const dir = mkdtempSync(join(tmpdir(), 'ci-provision-'));
  const pins = join(dir, 'scripts/ci/agent-sources.tsv');
  const builder = 'codefly-dev/service-go\t0.0.1\t' + 'a'.repeat(40);
  const gateway = 'codefly-dev/service-object-storage\t0.0.2\t' + 'b'.repeat(40);
  const env = {
    ...process.env, PATH: `${dir}:${process.env.PATH}`, RUNNER_TEMP: dir, CODEFLY_HOME: join(dir, 'home'),
    GITHUB_ENV: join(dir, 'env'), GITHUB_OUTPUT: join(dir, 'outputs'), AGENT_CACHE_HIT: '', GO_BUILDERS_READY: '',
  };
  const run = (step, extra = {}, success = true) => {
    const result = spawnSync('bash', ['-eo', 'pipefail', '-c', step.run], {
      encoding: 'utf8', cwd: dir, env: { ...env, ...extra },
    });
    assert.equal(result.status === 0, success, result.stderr);
    return result.stdout.trim();
  };
  const stub = (name, body) => writeFileSync(join(dir, name), '#!/bin/bash\nset -eu\n' + body, { mode: 0o755 });
  try {
    mkdirSync(join(dir, 'scripts/ci'), { recursive: true });
    writeFileSync(join(dir, 'scripts/ci/provision-agents.sh'), readFileSync(join(root, 'scripts/ci/provision-agents.sh')));
    stub('go', 'echo fixture');
    stub('git', `
      if [[ $1 == init ]]; then
        mkdir "$3"
        echo "version: \${3##*-}" > "$3/agent.codefly.yaml"
        if [[ $3 != */service-go-* ]]; then
          echo "  agent: codefly.dev/go:0.0.1" >> "$3/agent.codefly.yaml"
        fi
      fi`);
    stub('codefly', `
      [[ "$1 $2 $3 $4" == "agent build --native-only --dir" ]]
      mkdir -p "$CODEFLY_HOME/agents"
      basename "$5" | tee "$CODEFLY_HOME/agents/\$(basename "$5")"`);
    stub('docker', 'echo "$1 $2 $3"');
    const digest = rows => {
      writeFileSync(pins, rows.join('\n') + '\n');
      run(steps.find(step => step.id === 'inputs'));
      return readFileSync(env.GITHUB_OUTPUT, 'utf8').trim().split('\n').at(-1);
    };
    const key = digest([builder]);
    assert.match(key, /^builders=[0-9a-f]{64}$/);
    assert.notEqual(digest([builder.replace(/a{40}/, 'c'.repeat(40))]), key);
    assert.equal(digest([builder, gateway]), key);
    const bootstrap = steps.find(step => step.env?.AGENT_CACHE_HIT === '${{ steps.builders.outputs.cache-hit }}');
    const services = steps.find(step => step.env?.GO_BUILDERS_READY === 'true');
    assert.equal(run(bootstrap), 'service-go-0.0.1');
    assert.equal(run(bootstrap, { AGENT_CACHE_HIT: 'true' }), '');
    assert.equal(run(services, { GO_BUILDERS_READY: 'true', PREPARE_ONLY: 'true' }), 'service-object-storage-0.0.2');
    assert.equal(readFileSync(env.GITHUB_ENV, 'utf8').includes('SOS_GATEWAY_IMAGE'), false);
    const image = 'build --tag service-object-storage:' + 'b'.repeat(40);
    assert.equal(run(services, { GO_BUILDERS_READY: 'true' }), 'service-object-storage-0.0.2\n' + image);
    assert.equal(run(services, { GO_BUILDERS_READY: 'true', AGENT_CACHE_HIT: 'true' }), image);
    digest([gateway, builder]);
    run(services, { GO_BUILDERS_READY: 'true' }, false);
    rmSync(join(env.CODEFLY_HOME, 'agents/service-object-storage-0.0.2'));
    const installed = join(env.CODEFLY_HOME, 'agents/service-go-0.0.1');
    writeFileSync(installed, 'corrupt');
    run(bootstrap, { AGENT_CACHE_HIT: 'true' }, false);
    rmSync(installed);
    run(bootstrap, { AGENT_CACHE_HIT: 'true' }, false);
    digest([builder, gateway]);
    // Standalone provisioning has no preloaded builders.
    assert.equal(run(services), 'service-go-0.0.1\nservice-object-storage-0.0.2\n' + image);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('every buf setup authenticates, so no job resolves a release on the shared anonymous rate limit', () => {
  const steps = Object.values(workflow.jobs)
    .flatMap(job => job.steps ?? [])
    .filter(step => typeof step.uses === 'string' && step.uses.startsWith('bufbuild/buf-setup-action@'));
  assert.ok(steps.length > 0);
  for (const step of steps) {
    assert.equal(step.with?.github_token, '${{ secrets.GITHUB_TOKEN }}');
  }
});

test('disk preparation skips unnecessary deletion, stops when sufficient, and fails when exhausted', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ci-disk-'));
  try {
    const log = join(dir, 'removed');
    writeFileSync(join(dir, 'df'), `#!/bin/bash
echo 'Filesystem 1024-blocks Used Available Capacity Mounted'
available="$INITIAL_SPACE"
if [[ "$RECOVER_SPACE" == true && -s "$DELETE_LOG" ]]; then available=20000000; fi
echo "disk 40000000 0 $available 0% /"
`, { mode: 0o755 });
    writeFileSync(join(dir, 'sudo'), '#!/bin/bash\nprintf "%s\\n" "$*" >> "$DELETE_LOG"\n', { mode: 0o755 });
    for (const [initial, recover, status, deletions] of [
      ['20000000', 'false', 0, 0], ['1000', 'true', 0, 1], ['1000', 'false', 1, 3],
    ]) {
      writeFileSync(log, '');
      const result = spawnSync('bash', [join(root, 'scripts/ci/ensure-disk-space.sh')], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, DELETE_LOG: log, INITIAL_SPACE: initial, RECOVER_SPACE: recover },
      });
      assert.equal(result.status, status, result.stderr);
      assert.equal(readFileSync(log, 'utf8').split('\n').filter(Boolean).length, deletions);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
