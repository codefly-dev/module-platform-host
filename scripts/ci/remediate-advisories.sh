#!/usr/bin/env bash
# Remediate the transitive advisories `npm audit fix` can reach in each lockfile
# directory given, and keep a rewritten lockfile only when it carries fewer
# advisories than the one it replaces.
#
# `npm audit fix` is not a fixed point. Where an advisory has no fixed version
# inside the declared ranges it still rewrites the lockfile, moving a dependency
# to whichever sibling release avoids the advisory this time, and on the next
# run moves it back: measured on the frontend lockfile, successive runs
# alternated between two trees, five moderate advisories and then six, for as
# long as they were repeated. A daily job that took every rewrite therefore
# never found the lockfile unchanged, so it pushed a remediation branch and
# asked for a pull request every day, including the day after one was merged —
# and half of those "remediations" added an advisory.
#
# So a rewrite is judged by what it is for. The counts are compared most severe
# first, and a rewrite that does not lower them is discarded: the lockfile is
# put back and the directory is reported as having nothing to remediate.
set -euo pipefail

# The production advisory counts of one directory's lockfile, most severe first.
# `npm audit` exits non-zero whenever it finds anything, which is not a failure
# of the count.
advisories() {
  (npm --prefix "$1" audit --omit=dev --json || true) |
    jq -ce '.metadata.vulnerabilities | [.critical, .high, .moderate, .low, .info]'
}

kept="$(mktemp)"
trap 'rm -f "$kept"' EXIT

for directory in "$@"; do
  lockfile="$directory/package-lock.json"
  before="$(advisories "$directory")"
  cp "$lockfile" "$kept"
  # `audit fix` exits non-zero when advisories remain after the safe fixes; the
  # caller's residual gate is the authoritative check, so a partial fix must not
  # abort the run before a pull request is opened.
  npm --prefix "$directory" audit fix --package-lock-only --omit=dev || true
  if cmp -s "$kept" "$lockfile"; then
    echo "$directory: nothing to remediate (advisories by severity: $before)"
    continue
  fi
  after="$(advisories "$directory")"
  # jq orders arrays element by element, so this is "strictly fewer, most
  # severe first".
  if jq -ne --argjson before "$before" --argjson after "$after" '$after < $before' >/dev/null; then
    echo "$directory: remediated (advisories by severity: $before -> $after)"
  else
    echo "$directory: audit fix rewrote the lockfile without lowering its advisories ($before -> $after); discarded"
    cp "$kept" "$lockfile"
  fi
done
