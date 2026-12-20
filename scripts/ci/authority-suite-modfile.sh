#!/usr/bin/env bash
# Run in the Accounts module, with a Git repository, a commit and a fresh
# directory owned by the caller. Only the disposable files are modified.
set -euo pipefail
export GOWORK=off
source_repo="$1"
main_sha="$2"
authority="$(cd "$3" && pwd -P)"

# A library on main can require a sibling whose tag is still pending.
# Go ignores dependency-local replaces. Resolve the entire family from
# one tree before loading the module graph, leaving Accounts' pins intact.
suite_mod="$authority/accounts.mod"
cp go.mod "$suite_mod"
cp go.sum "$authority/accounts.sum"
git -C "$source_repo" archive --format=tar "$main_sha" libraries | tar -x -C "$authority"
edits=()
find "$authority/libraries" -name go.mod -type f -print0 > "$authority/modules"
while IFS= read -r -d '' mod; do
  dir="${mod%/go.mod}"
  edits+=("-replace=github.com/codefly-dev/authority/${dir#"$authority"/}=$dir")
done < "$authority/modules"
go mod edit -modfile="$suite_mod" "${edits[@]}"
go mod tidy -modfile="$suite_mod"

# Regression check for transitive libraries such as hop. A published
# fallback could pass the suite while testing different code from main.
go list -modfile="$suite_mod" -deps -test -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' ./pkg/adapters > "$authority/deps"
awk -v root="$authority/" '
  /^github[.]com\/codefly-dev\/authority\// {
    path = $1
    sub(/^github[.]com\/codefly-dev\/authority\//, "", path)
    sub(/^[^ ]+ /, "")
    if ($0 != root path) { print "::error::wrong authority source for " path ": " $0; bad = 1 }
    if (path == "libraries/conformance/go") suite = 1
  }
  END { exit (bad || !suite) }
' "$authority/deps"
