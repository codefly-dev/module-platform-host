#!/usr/bin/env bash
# Prepare a disposable Accounts modfile against the libraries in one Authority
# snapshot. Go ignores replace directives in dependency modules, so this
# consumer must resolve sibling imports even before their release tags exist.
set -euo pipefail
snapshot="$1"
modfile="$snapshot/accounts.mod"
cp go.mod "$modfile"
cp go.sum "$snapshot/accounts.sum"
for library in authority-core conformance authority-client delivery resources hop solutionhost; do
  dir="$snapshot/libraries/$library/go"
  module="github.com/codefly-dev/authority/libraries/$library/go"
  test -f "$dir/go.mod"
  go mod edit -modfile="$modfile" -replace="$module=$dir"
done
go mod tidy -modfile="$modfile"
