# Goal is for customers to be ready to ship micro-SaaS

It needs to stay as generic as possible.

Hierarchy

Organization
:has_many Team

Team
:has_many User

User

Customer
:oneof Organization/Team/User


Permissions

RBAC model

### Incomplete suspension containment

Suspension commits the user status and session revocations before publishing
bearer-revocation markers. A failed marker write reports
`ErrSessionEndIncomplete`; it does not roll back suspension or report complete
containment. Retrying suspension includes previously invalidated, unexpired
sessions so missing session and family markers can be published again.
The reconciliation sweep also republishes markers from durable revoked,
unexpired session rows on startup and every minute. Failed publication is
retried after restart as well. Session cleanup retains rows until expiry.

### Warehouse audit reader

The accounts audit reader can query a committed-event view through the
`codefly.warehouse.v0.Warehouse` gRPC service. The caller supplies the
authenticated warehouse client and its dataset. Application queries target
`audit_events_committed` in that dataset. The view must expose the public
fields of committed events, including `category`, `namespace`, `created_at`
(a timestamp) and `payload` (JSON). Pending, rolled-back and duplicate
attempts must be excluded by the view's publisher.

The application authorizes organization and resource access before dispatch.
The reader binds the resulting tenant, resource and payload filters and decodes
the Arrow stream. PostgreSQL remains the runtime default. Warehouse reads are
tested against a gRPC fixture; production selection requires a writer and
recovery protocol with the same committed-event visibility.
