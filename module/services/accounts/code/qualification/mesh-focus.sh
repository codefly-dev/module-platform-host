#!/usr/bin/env bash
# Local diagnostics. A misspelled -run filter or skipped case must never
# turn a missing permission check into a successful run.
set -euo pipefail
suite=TestAccountsPassesTheHostInterfaceConformanceSuite
mint="TestHostComposition/a_delivery_and_a_mint_open_no_more_transactions_on_a_host_composing_more_modules"
binding="$suite/a_role-gated_module's_read_binding_carries_what_the_person's_role_holds_at_its_target"
grants="$suite/a_role's_addressed_grant_on_this_host's_own_mints:_agents,_revocation,_narrowing,_the_installation's_agent"
offer=TestAReviewedOfferShowsEachRolesOperationsAndTools
pkg=adapters
tag=meshconformance
case "$1" in
  waypoint)
    pkg=business
    tag=meshproof
    cases=(TestMeshLogRollover TestAccountsWaypoint TestDatasourceWaypoint TestMeshAuthorizerAdmission TestMeshDecisionAudit TestMeshDecisionRequiresAudit)
    ;;
  regressions) cases=("$mint" "$binding" "$offer") ;;
  grants) cases=("$grants" "$binding") ;;
  mint) cases=("$mint") ;;
  binding) cases=("$binding") ;;
  offer) cases=("$offer") ;;
  *) echo "Unknown mesh test group $1" >&2; exit 2 ;;
esac
shift

# Go matches each slash-separated name independently. Anchor every part.
pattern=
for name in "${cases[@]}"; do
  pattern+="${pattern:+|}^${name%%/*}$"
  if [[ $name == */* ]]; then
    pattern+="/^${name#*/}$"
  fi
done
log=$(mktemp)
trap 'rm -f "$log"' EXIT
"$@" -count=1 -v -tags "$tag" -run "$pattern" "./pkg/$pkg" | tee "$log"
for name in "${cases[@]}"; do
  grep -Fq -- "--- PASS: $name (" "$log" || { echo "Missing pass for $name" >&2; exit 1; }
done
