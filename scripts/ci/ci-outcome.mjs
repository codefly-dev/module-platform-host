#!/usr/bin/env node
// Render what a Codefly CI phase actually verified.
//
// `Codefly CI passed: 9 passed, 0 reused` is the whole story a reader gets
// today, and it leaves the two questions that decide whether a green check
// means anything: which services were *not* looked at, and which ones passed on
// evidence this run did not produce. A reused task is a task that did not run.
// A service outside the plan is a service nobody tested. Both are correct and
// both are invisible.
//
// The pinned CLI has a single status_reason. Newer reports can explain
// the lookup and publication separately. A PR can read a verified result
// even though it cannot publish one of its own.
//
// Usage: ci-outcome.mjs <report.json>
// Writes a table to stdout and, when GitHub provides one, to the step summary.
import { readFileSync, appendFileSync } from 'node:fs';

const path = process.argv[2];
if (!path) {
  console.error('usage: ci-outcome.mjs <report.json>');
  process.exit(2);
}

let report;
try {
  report = JSON.parse(readFileSync(path, 'utf8'));
} catch (error) {
  // A phase that selected nothing writes no report, and a phase that died
  // before reporting is already failing on its own. Neither is this script's
  // failure to announce: it explains a run, it does not judge one.
  console.log(`No CI report at ${path} (${error.code ?? error.message}); nothing to report.`);
  process.exit(0);
}

const tasks = Array.isArray(report.tasks) ? report.tasks : [];
const service = task => task.resource ?? task.service ?? task.id ?? '(unknown)';
const seconds = task => (typeof task.duration_ms === 'number' ? `${(task.duration_ms / 1000).toFixed(1)}s` : '');

// Human age of a record, so "reused" carries how stale the evidence is.
function age(recordedAt) {
  if (!recordedAt) return 'unknown';
  const when = Date.parse(recordedAt);
  if (Number.isNaN(when)) return 'unknown';
  const minutes = Math.max(0, Math.round((Date.now() - when) / 60000));
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours}h ago` : `${Math.round(hours / 24)}d ago`;
}

// Capability checks can skip a task after it started and missed the cache.
const executed = [];
const reused = [];
const notRun = [];
for (const task of tasks) {
  if (task.status === 'skipped' || task.status === 'pending' ||
      (task.status === 'cancelled' && !task.started_at)) notRun.push(task);
  else if (task.cache?.status === 'hit' || task.status === 'reused') reused.push(task);
  else executed.push(task);
}

// Older reports can omit the reason for an ineligible task.
function ineligibleBecause(cache) {
  const inputs = cache.inputs ?? {};
  if (!inputs.environment) return 'no execution environment identity was declared';
  if (!inputs.cli_digest) return 'the running CLI binary is unbound';
  if (!inputs.agent?.digest) return 'the resolved agent binary is unbound';
  if (!inputs.repository_rest_digest) return 'unattributed repository inputs are unbound';
  return 'this task was ineligible for reuse';
}

// A legacy status_reason is the last decision, so it cannot reliably
// explain a lookup. Use it only when no separate reasons are present.
const cell = value => String(value).replace(/[\r\n]+/g, ' ').replaceAll('|', '\\|');
function cacheDecision(cache) {
  if (!cache || cache.status === 'identity_only') return '';
  if (cache.lookup_reason) return `${cell(cache.status)} (lookup) — ${cell(cache.lookup_reason)}`;
  if (!cache.publication_reason && cache.status_reason) {
    return `${cell(cache.status)} (last decision) — ${cell(cache.status_reason)}`;
  }
  return cell(cache.status ?? '');
}

function publicationReason(cache) {
  if (!cache || cache.stored !== false || cache.status === 'identity_only') return '';
  if (cache.publication_reason || cache.reason) return cache.publication_reason || cache.reason;
  if (cache.status === 'ineligible' && !cache.status_reason && !cache.lookup_reason) return ineligibleBecause(cache);
  return '';
}
const withheld = executed.filter(task => task.status === 'passed' && publicationReason(task.cache));

const lines = [];
const out = line => lines.push(line);

const phases = Array.isArray(report.phases) ? report.phases.join(', ') : '';
out(`### ${report.phase || phases || 'Codefly CI'} — what this verified`);
out('');
out(`**${executed.length} executed**, **${reused.length} reused**, **${notRun.length} not run**. ${tasks.length} task(s) in the plan.`);
out('');

if (executed.length) {
  out('| executed now | status | time | cache decision |');
  out('| --- | --- | --- | --- |');
  for (const task of executed) {
    out(`| ${service(task)} | ${task.status ?? '?'} | ${seconds(task)} | ${cacheDecision(task.cache)} |`);
  }
  out('');
}

if (reused.length) {
  out('| NOT run — reused prior evidence | signed by | recorded |');
  out('| --- | --- | --- |');
  for (const task of reused) {
    // Provenance of the record this task stood on. The age is the part a
    // reader judges: evidence from an hour ago on main reads very differently
    // from evidence from last week.
    const reuse = task.cache?.reuse ?? {};
    const from = [reuse.reference, reuse.run].filter(Boolean).join(' @ ') || 'a previously verified run';
    const revision = reuse.revision ? ` (${reuse.revision.slice(0, 8)})` : '';
    out(`| ${service(task)} | ${from}${revision} | ${age(reuse.recorded_at)} |`);
  }
  out('');
}

if (notRun.length) {
  out('| NOT run — in the plan | status | why |');
  out('| --- | --- | --- |');
  for (const task of notRun) {
    out(`| ${service(task)} | ${task.status} | ${cell(task.status_reason ?? '')} |`);
  }
  out('');
}

const stored = executed.filter(task => task.cache?.stored === true);
if (stored.length) {
  out(`**${stored.length} result(s) stored by this run.**`);
  out('');
}

// Services the plan never selected: real coverage information, and the reason
// a reader most often wants ("did anything check the frontend?").
const skipped = Array.isArray(report.not_selected) ? report.not_selected : [];
if (skipped.length) {
  out('| NOT tested — outside this plan | why |');
  out('| --- | --- |');
  for (const entry of skipped) {
    out(`| ${entry.service ?? entry} | ${entry.reason ?? 'nothing it depends on changed'} |`);
  }
  out('');
}

if (withheld.length) {
  out('> **Results were not published.**');
  out('');
  for (const task of withheld) {
    out(`> - \`${service(task)}\`: ${cell(publicationReason(task.cache))}`);
  }
  out('');
}

const summary = lines.join('\n');
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) {
  try {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  } catch (error) {
    // The summary is a convenience; failing to write it must not fail a phase
    // whose work already succeeded.
    console.error(`could not write the step summary: ${error.message}`);
  }
}
