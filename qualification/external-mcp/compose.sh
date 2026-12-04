#!/usr/bin/env bash
set -euo pipefail
# The caller owns this fresh directory and the Codefly process.
root=$1
client_origin=${2:-}
metadata_url=${MCP_CLIENT_METADATA_URL:-}
here=$(cd "$(dirname "$0")" && pwd)
cli=${CODEFLY_BINARY:-codefly}
workspace=$(basename "$root" | tr '[:upper:]' '[:lower:]')
cd "$root"
"$cli" init workspace "$workspace" --layout modules --default
cd "$workspace"
"$cli" add solution mcp-proof --package-id example/mcp-proof --yes
"$cli" add module platform-host --source "$here/../../module" --yes
rm modules/mcp-proof/workspace.codefly.yaml
# Exercise a backend without a federated page. Keep the generated MCP offer,
# installation step and policy intact. Login and consent are the host's pages.
backend=modules/mcp-proof/services/backend
patch -d "$backend" -p0 < "$here/headless.patch"
rm "$backend/solution.frontend.codefly.yaml"
cat >>workspace.codefly.yaml <<'YAML'
environments:
    - name: local
      fixture: dev-admin
      host:
          coordinate: codefly/local/platform-host
          component: platform-host
          gateway: platform-host/auth-gateway
          domain: local
          audience: accounts
          trust_domain: accounts.local
          delivery: platform-host/accounts/connect
YAML
mkdir -p configurations/local
cat >configurations/local/authority.env <<'ENV'
endpoint=${endpoint:platform-host/accounts/connect}
organization=acme
ENV
cat >configurations/local/fixture-grants.yaml <<'YAML'
roles: []
assignments: []
installations:
  - org: Acme Corp
    target: mcp-proof
    role: user
    owner: alice@acme.com
    members:
      user: [carol@acme.com]
      admin: [dana@example.com]
YAML
scope=$(basename "$root")
config=$here/../../module/configurations/local
sed 's|^APP_BASE_URL=.*|APP_BASE_URL=${endpoint:platform-host/frontend/http}|' "$config/application.env" >configurations/local/application.env
client=""
if [[ -n "$client_origin" ]]; then
  client=$(jq -cn --arg origin "$client_origin" '[{client_id:"qualification",name:"Qualification client",kind:"public",origins:[$origin],redirect_uris:[($origin+"/callback")]}]')
fi
awk -v client="$client" -v metadata="$metadata_url" '
  /^IDENTITY_REGISTERED_CLIENTS=/ { print "IDENTITY_REGISTERED_CLIENTS=" client; next }
  /^IDENTITY_CLIENT_METADATA_DOCUMENTS=/ { print "IDENTITY_CLIENT_METADATA_DOCUMENTS=" metadata; next }
  { print }
' "$config/identity.env" >configurations/local/identity.env
exec "$cli" run service mcp-proof/backend platform-host/frontend --headless --naming-scope "$scope" --readiness-timeout 40m
