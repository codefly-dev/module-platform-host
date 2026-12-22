// Stream slow cases from one Go package. Parent times include their subtests.
// Keep package diagnostics (including TestMain's claim) and failed test output.
import { createInterface } from 'node:readline';

const pending = new Map();
for await (const line of createInterface({ input: process.stdin })) {
  let event;
  try {
    event = JSON.parse(line);
  } catch {
    // Plain diagnostics can precede the package verdict. Keep reading.
  }
  if (typeof event?.Action !== 'string' ||
      (['output', 'build-output'].includes(event.Action) && typeof event.Output !== 'string')) {
    process.stdout.write(line + '\n');
    continue;
  }
  const { Action, Package, Test, Output, Elapsed } = event;
  if (Action === 'output' || Action === 'build-output') {
    if (Test) pending.set(Test, (pending.get(Test) ?? '') + Output);
    else process.stdout.write(Output);
  } else if (Action === 'pass' && (!Test || Elapsed >= 10)) {
    console.log(JSON.stringify({ Package, Test, Elapsed }));
  } else if (Action === 'fail') {
    if (Test) {
      process.stdout.write(pending.get(Test) ?? '');
    } else {
      // A panic or timeout can end the package without a per-test verdict.
      for (const output of pending.values()) process.stdout.write(output);
    }
  }
  if (Action === 'pass' || Action === 'skip' || Action === 'fail') pending.delete(Test);
}
