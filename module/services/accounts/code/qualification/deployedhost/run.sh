#!/usr/bin/env bash
# Qualify an existing disposable deployment. Never create a cluster or enable
# the mesh assertion here. The operator must establish transport first.
set -euo pipefail
cd "$(dirname "$0")"
context=${MESH_PROOF_CONTEXT:?select the disposable k3d-authz- context}
[[ $context == k3d-authz-* && $(kubectl config current-context) == "$context" ]]
namespace=saas-starter
kube() { kubectl --context "$context" --namespace "$namespace" "$@"; }
[[ $(kube config view --minify -o jsonpath='{.clusters[0].cluster.server}') =~ ^https://127\.0\.0\.1:[0-9]+$ ]]
[[ $(kube get nodes -o jsonpath='{.items[*].metadata.name}') == "$context-server-0" ]]
kube get peerauthentication accounts-conformance -o json |
  jq -e '.spec.mtls.mode == "STRICT" and .spec.selector == null' >/dev/null
kube rollout status deploy/accounts --timeout=90s
kube wait --for=condition=Ready pod/conformance --timeout=60s
kube get pod -l app=accounts -o json |
  jq -e '.items | length == 1 and .[0].metadata.labels["security.istio.io/tlsMode"] == "istio"' >/dev/null
kube get pod conformance -o json |
  jq -e '.spec.serviceAccountName == "conformance" and .metadata.labels["security.istio.io/tlsMode"] == "istio"' >/dev/null
arch=$(kube get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')
port=$(kube get svc accounts -o json | jq -er '.spec.ports[] | select(.name=="connect-port") | .targetPort | numbers')
work=$(mktemp -d)
created=false
cleanup() {
  rm -rf "$work"
  if $created; then kube delete authorizationpolicy conformance-deny-keys; fi
}
trap cleanup EXIT
GOWORK=off GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -tags deployedhost -o "$work/probe" .
kube cp -c probe ../../fixtures/embedded/dev-admin.yaml conformance:/tmp/dev-admin.yaml
kube cp -c probe "$work/probe" conformance:/tmp/probe
kube cp -c probe ../../../../../contracts/api/accounts/connect/contract.binpb conformance:/tmp/contract.binpb
keys=keys_name_one_Ed25519_key_and_an_issuer
cases=(
  "$keys"
  a_fixture_person_signs_in_and_an_unknown_token_is_refused
  every_fixture_person_listed_signs_in_as_that_person
  "a_page_asks_who_its_bearer_is,_and_a_bearer_naming_no_session_is_refused"
  Current_names_the_person_and_organization_for_display
  installation_inventory_is_an_administrator_read
  every_refusal_reaches_the_caller_as_the_status_code_the_contract_names
)
probe() {
  kube exec conformance -c probe -- ./probe -test.v -test.timeout=90s -test.run "^TestDeployedHost$/^($1)$"
}
suite() {
  local IFS='|'
  probe "${cases[*]}" | tee "$work/result"
  for name in "${cases[@]}"; do
    grep -Fq -- "--- PASS: TestDeployedHost/$name (" "$work/result" || { echo "Missing case $name" >&2; return 1; }
  done
}
suite
# Give Envoy time to receive the policy. Require both a specific refusal
# and the inbound access log for this policy, never just a failed command.
denials() {
  kube logs deploy/accounts -c istio-proxy |
    awk '/rbac_access_denied_matched_policy.*conformance-deny-keys/{n++} END{print n+0}'
}
before=$(denials)
sed "s/@CONNECT_PORT@/$port/" deny-keys.yaml.in | kube create -f -
created=true
for i in {1..20}; do
  if ! probe "$keys" >"$work/denied" 2>&1; then break; fi
  sleep 1
done
grep -Fq 'AuthorityService/Keys: rpc error: code = PermissionDenied desc = RBAC: access denied' "$work/denied" || { cat "$work/denied" >&2; exit 1; }
for i in {1..20}; do
  if (( $(denials) > before )); then break; fi
  if [[ $i == 20 ]]; then echo "No fresh Envoy denial" >&2; exit 1; fi
  sleep 1
done
echo "Confirmed Istio denied Keys for the probe"
kube delete authorizationpolicy conformance-deny-keys
created=false
for i in {1..20}; do
  if probe "$keys" >"$work/restored"; then break; fi
  sleep 1
done
suite
