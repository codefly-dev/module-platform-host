import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Exercise the actual pipeline without checking out Authority or starting
// services. The package claim must still fail CI even after all tests pass.
const script = readFileSync(new URL('./host-interface-conformance-main.sh', import.meta.url), 'utf8');
const command = script.slice(script.lastIndexOf('\nCONFORMANCE_REQUIRE_CLAIM=1 go test'));
function run(events, status = 0) {
  const result = spawnSync('bash', ['-eu', '-o', 'pipefail', '-c', `
    repo_root="$PWD"
    modfile="authority snapshot/accounts.mod"
    go() {
      test "$CONFORMANCE_REQUIRE_CLAIM" = 1 || return 2
      printf '%s\\n' "$@" >&2
      cat
      return ${status}
    }
    ${command}
  `], {
    cwd: new URL('../../', import.meta.url),
    input: events.map(event => typeof event === 'string' ? event :
      JSON.stringify({ Package: 'accounts/pkg/adapters', ...event })).join('\n'),
    encoding: 'utf8',
  });
  assert.deepEqual(result.stderr.trim().split('\n'), [
    'test', '-json', '-modfile=authority snapshot/accounts.mod', '-count=1', '-timeout', '45m', './pkg/adapters',
  ]);
  assert.equal(result.status, status);
  return result.stdout;
}

test('authority main reports slow cases and package time without passing logs', () => {
  const output = run([
    { Action: 'output', Test: 'TestHost', Output: 'fixture noise\n' },
    { Action: 'pass', Test: 'TestHost/quick', Elapsed: 0.1 },
    { Action: 'pass', Test: 'TestHost/slow', Elapsed: 20 },
    { Action: 'pass', Test: 'TestHost', Elapsed: 21 },
    { Action: 'pass', Elapsed: 25 },
  ]);
  assert.match(output, /TestHost\/slow.*20/);
  assert.match(output, /accounts\/pkg\/adapters.*25/);
  assert.doesNotMatch(output, /quick|fixture noise/);
});

test('unexpected stdout does not hide later failures or change the Go exit status', () => {
  const output = run([
    { Action: 'output', Test: 'TestHost', Output: 'assertion failed\n' },
    'go: some plain line',
    'null',
    { Action: 'fail', Test: 'TestHost', Elapsed: 1 },
    { Action: 'output', Output: 'claim NOT checked\n' },
    { Action: 'fail', Elapsed: 1 },
  ], 17);
  assert.equal(output, 'go: some plain line\nnull\nassertion failed\nclaim NOT checked\n');
});

test('test, claim and build diagnostics survive a failed Go command', () => {
  const output = run([
    { Action: 'output', Test: 'TestHost', Output: 'assertion failed\n' },
    { Action: 'fail', Test: 'TestHost', Elapsed: 1 },
    { Action: 'output', Test: 'TestOther', Output: 'panic during setup\n' },
    { Action: 'output', Output: 'claim NOT checked\n' },
    { Action: 'fail', Elapsed: 1 },
    { Action: 'build-output', Output: 'build diagnostic\n' },
  ], 17);
  assert.match(output, /assertion failed/);
  assert.match(output, /panic during setup/);
  assert.match(output, /claim NOT checked/);
  assert.match(output, /build diagnostic/);
});
