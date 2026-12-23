# Optional audit gateways

Source CI runs both gateway agents in the repository's `local` environment
using their in-memory backend. This leaves the default Accounts sink on
PostgreSQL. The `local-dogfood` and `aws` environments exclude both gateways.

The host module uses PostgreSQL by default. To deploy warehouse audit, add the following entry to the consuming product's workspace modules alongside its existing host. Use the same released Git revision for both modules.

```yaml
- name: audit-warehouse
  source: codefly-dev/module-platform-host
  module: modules/audit-warehouse
  version: <host-git-revision>
```

Set `AUDIT_SINK=warehouse` on accounts. In the product configuration profile, set the following values in `audit-warehouse.env`. The endpoint resolver supplies each gRPC address. The dataset must name the audit **details** dataset whose partition retention the environment manages.

```dotenv
read-endpoint=${endpoint:audit-warehouse/audit-read/grpc}
write-endpoint=${endpoint:audit-warehouse/audit-write/grpc}
dataset=<audit-details-dataset>
```

Set the `warehouse` configuration of **each** gateway to `SWH_BACKEND=bigquery`, `SWH_DATABASE=<project>`, `SWH_DATASET=<audit-details-dataset>` and `SWH_LOCATION=<dataset-location>`. The service declarations use an in-memory backend for local fixtures.

Configure two independent secrets through the product environment's `service-secrets` store. Generate the accounts keys under workspace group `audit-warehouse`. Each gateway already declares `SWH_AUTH_TOKEN` as a value-less secret key in its own `warehouse` group (`configurations/local/warehouse.secret.env`), which is what makes a render emit its Secret reference; include the `local` configuration profile in the environment and add no second generator for it, because a generator per key would mint two values for one shared property. Use `services.<service>.remote-keys` to point each pair at the same secret-store key and property. The table names the rendered environment keys. Only secret references belong in the deployment manifest.

| Accounts key | Gateway key | Shared remote secret |
| --- | --- | --- |
| CODEFLY__WORKSPACE_SECRET_CONFIGURATION__AUDIT_WAREHOUSE__READ_TOKEN | CODEFLY__SERVICE_SECRET_CONFIGURATION__AUDIT_WAREHOUSE__AUDIT_READ__WAREHOUSE__SWH_AUTH_TOKEN | Dedicated reader token |
| CODEFLY__WORKSPACE_SECRET_CONFIGURATION__AUDIT_WAREHOUSE__WRITE_TOKEN | CODEFLY__SERVICE_SECRET_CONFIGURATION__AUDIT_WAREHOUSE__AUDIT_WRITE__WAREHOUSE__SWH_AUTH_TOKEN | Dedicated writer token |

Bind the reader gateway's workload identity to the project's query-job permission and read access to the audit data. Bind the writer gateway's separate identity to append data. A separate schema owner installs [the partitioned table and committed-event view](../../module/services/accounts/warehouse/schema.sql) before traffic starts. Both services declare `ingress-policy-owner: cell`. Both gateways pin [warehouse v0.0.7](https://github.com/codefly-dev/service-warehouse/releases/tag/v0.0.7) for cell-owned ingress, service-scoped credentials and deployment composition provenance. Keep both service declarations and the CI source revision in `scripts/ci/agent-sources.tsv` on the same release. Verify the cell installs strict mTLS and a gateway ingress policy limited to the Accounts callers on the encrypted transport. The application project must never need permission to write network policy. Verify both routes, the secret projections, and table partition expiration in the target environment before enabling warehouse mode.
