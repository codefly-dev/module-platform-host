# Accounts trust boundary

The authenticated product has one public entry: `frontend/http`. The frontend
same-origin proxy reaches the private `auth-gateway/rest` gateway, which then
reaches private Accounts REST/Connect endpoints. Accounts transports and the
auth-gateway HTTP endpoint are not publicly exported by `module.codefly.yaml`.

## Listener contract

| Listener | Callers | Admitted RPCs | Credential |
|---|---|---|---|
| `grpc` | Private module services and diagnostics | Public and tenant RPCs | The caller's own bearer, verified here: this host's access token, or an API key |
| `rest` | `auth-gateway` | Public and tenant HTTP routes; internal gRPC multiplexed over h2c | REST uses tenant policy; gRPC admits internal-tier RPCs only with `CODEFLY_INTERNAL_TOKEN` |
| `connect` | `auth-gateway` | Public and tenant Connect RPCs | The caller's own bearer, verified here: this host's access token, or an API key |

No listener accepts an identity header as a login. `CODEFLY_GATEWAY_TOKEN` and
`CODEFLY_INTERNAL_TOKEN` are shared secrets, and neither makes a request a
signed-in user ([Who is calling](#who-is-calling)).

Tenant gRPC, Connect, and the REST-to-gRPC backend reject internal-tier RPCs
even when an internal token is present. On the private REST listener, HTTP/2
`application/grpc` traffic is dispatched to a separate internal gRPC server
which rejects every non-internal RPC. Unknown methods fail closed everywhere.

## Internal-authority reach gate (mesh)

Reach and identity are split. Even though the internal RPCs stay multiplexed on
the shared HTTP port, the mesh gates *reach* by caller workload identity: an
Istio `AuthorizationPolicy` (`allow-accounts-internal-authority`, generated from
the `EXPOSURE_INTERNAL` methods in the service catalog) **allows the internal
method paths only from the service accounts of the callers the workspace
topology declares**, so every other source principal — the ingress gateway's
included — is denied by default. Combined with namespace
`PeerAuthentication: STRICT`, a request to an internal method path from a
principal the policy does not name is rejected at the mesh before the handler.
Istio matches by request path, so this holds without a dedicated port.

mTLS authenticates the *workload*, not the end user or tenant: it is the reach
gate only. `requireInternalCredential` remains the app-layer *identity* gate
(internal vs tenant), and per-RPC user/tenant checks stay necessary.

The mixed private listener is an in-module implementation detail, not a product
integration endpoint. It is intentionally absent from the module interface.
Cross-module installed product services depend on the named `authority`
endpoint instead (`P1-NET-007`), which serves only the module surface; the
public auth-gateway never exposes internal methods such as `ConsumeUsage`. The
outward-facing half of this
listener — what a composed module's client must resolve and must not require —
is [../../INTERNAL_TRANSPORT.md](../../INTERNAL_TRANSPORT.md).

## Who is calling

A request is a signed-in caller only through a credential it presents and
Accounts verifies itself, on every transport (Connect, gRPC, the REST routes
transcoded to Connect, and the plain-HTTP routes behind billing, the
subscription stream and the OAuth authorization grant):

- **This host's access token** (`Authorization: Bearer`, Ed25519, three
  minutes). Accounts checks the signature, issuer, audience, expiry and the
  revocation list, and reads everything about the caller from its claims: the
  person, the organization, the session, an impersonation's acting-as subject,
  the delegation chain (`act`), the registered client (`azp`), scoped roles,
  the assurance evidence (`amr`, `auth_time`, `acr`, the last MFA verification
  time), and the resource the token is bound to, if any.
- **An API key** (`Authorization: Bearer cfly_sk_…`). Accounts issued it and
  looks it up itself: the key resolves to its owner, its organization and the
  scope list stored with it, and stops resolving when it is revoked, expires
  or its owner leaves the organization.

Nothing else is read. The identity headers a forwarder can write beside a
request (`X-User-Id`, `X-Org-Id`, `X-Acting-As-User-Id`, `X-Session-Id`,
`X-Act`, `X-Client-Id`, `X-Scopes`, `X-Credential-Kind`, `X-Scoped-Roles`, the
assurance headers, `X-Codefly-Resource` and the rest of
`forwardedIdentityHeaders`) are removed from every request before admission,
whoever sent them and whatever arrives with them. A request carrying them with a
valid gateway token, or a valid internal token, and no bearer of its own is
`Unauthenticated`. Beside a bearer they change nothing: the caller is who the
bearer proves. `TestForwardedIdentityIsNotALoginEvenUnderTheGatewayCredential`
and `TestAForwardedCredentialAssertionIsRefusedOnEveryTransport` hold the
refusal, and `TestNoTransportReadsAForwardedIdentityHeader` fails if any
adapter reads one of those headers by name.

Accounts once believed those headers when they arrived with the gateway token.
That made one shared secret a login for any user, so the path is gone.

A token bound to a resource (RFC 8707: a second audience beside this host's)
is admitted at two procedures only, `WorkContextService/StartTask` and the
authority's `Issue`, where what is issued is held to the consumer the resource
names. Anywhere else on this host it would act as the person's whole session,
so Accounts refuses it there, as the gateway does.

### What the gateway does

The frontend removes caller-supplied origin trust headers, stamps the actual
browser origin with `CODEFLY_INTERNAL_TOKEN`, and forwards only API routes to
auth-gateway. The auth-gateway ext_authz check accepts that origin only after constant-time token
validation.

The gateway verifies the same bearer first, for its own decisions: admission,
rate limiting, routing, and the revocation check every other upstream relies
on. It forwards the bearer to Accounts unchanged. It still removes all
caller-supplied identity, organization, role, scope, MFA/assurance,
gateway-token, and internal-token headers before authorization, and every
`Grpc-Metadata-*` header with them, and after a successful check it stamps its
canonical identity headers. Those are for the upstreams that take the gateway's
word. Accounts does not, and removes them.

A caller's `Connection` header cannot remove anything the gateway stamps. The
gateway's reverse proxy deletes every header `Connection` names (RFC 9110
§7.6.1) after the identity headers and the gateway token are on the request;
left to it, `Connection: X-Scopes` would deliver an API key's identity to such
an upstream without its scope list. So the gateway applies `Connection` itself
first: the caller's own named headers are still dropped, a header only the
gateway may set never is, and the forwarded `Connection` names nothing but
`Upgrade`.

### What the gateway token still vouches for

The gateway stamps `X-Codefly-Gateway-Token` itself, on Accounts routes only.
The ext_authz check's answer never carries it, because the gateway's gRPC
listener returns that answer to any caller; an Envoy in front of Accounts must
stamp the token itself, and the generator in `auth-gateway/code/envoy.go` does
not. Accounts accepts it only when exactly one is presented and it matches in
constant time. With it, Accounts believes three things that only the gateway
knows and no credential of the caller's carries:

| Header | What it is | Where it is used |
|---|---|---|
| `X-Codefly-Public-Origin` | the browser origin the request came through | the OAuth and authorization-server routes that publish this host's address, held to `APP_BASE_URL` when that is configured |
| `X-Codefly-Installation-Id` | the installation the gateway's entitlement check admitted a resource-bound token under | the ceiling of a resource-confined mint or `Issue`; meaningful only beside a token that verified and is itself bound to a resource |
| `X-Codefly-Workload-Presenter` (gRPC) | the workload that presented a module mint at the gateway's protected listener | the module Work Context mint |

None of the three names a user. A request the gateway token arrives with is
refused when it names one of these, or any identity header, twice, and when it
asserts a solution identity (`X-Codefly-Solution-Id`,
`X-Codefly-Solution-Publisher`), which nothing on this host can prove.

The REST transcoder never turns a `Grpc-Metadata-`-prefixed header into
metadata, and carries across the hop only the bearer, the gateway token, the
public origin and the installation, each under its own name.

`CODEFLY_GATEWAY_TOKEN` is deliberately different from
`CODEFLY_INTERNAL_TOKEN`: neither grants what the other does.

### What the internal token authorizes

`CODEFLY_INTERNAL_TOKEN` admits a service to the internal-tier RPCs on the
internal listener, and to the installation-step HTTP route. It names no user.
Each of those procedures is told its subject in the request it is sent
(`CheckPermission`, `Decide`, `ValidateAPIKey`, `ResolveIdentity` and the rest
answer questions about a principal the caller names), so a holder of the token
can ask the authority about any principal, and several of the procedures change
state (`ConsumeUsage`, `RecordHopRefusal`, the installation steps). It is one
secret shared by every workload that declares `internal-auth`; the mesh policy
above is what narrows who can reach those paths. Replacing it with a
per-workload credential is the remaining item of this boundary.

### Remaining

Two things here still rest on a shared secret rather than a signature, and
neither is a user's identity:

- the three gateway facts above. The installation is the one with authority
  attached: a holder of the gateway token who also holds a person's
  resource-bound token could name a different installation of that person's
  organization as its ceiling.
- the internal token, as described.

### Cost

Accounts verifies every bearer, where it used to take the gateway's word on the
gateway path. A session costs it the revocation reads the gateway also makes,
and an API key is looked up twice per request, once by each. A
revocation-store outage now refuses requests at Accounts unless
`ACCOUNTS_REVOCATION_FAIL_OPEN` is set; `SIDECAR_REVOCATION_FAIL_OPEN` governs
the gateway's own check only.

## API-key scopes

An API key's authority is its scope list, checked against the scopes the RPC
declares in its method policy (`saas.policy.v1.method_policy.scopes`). The
Connect and gRPC interceptors check it on every RPC, before any handler, so it
covers the REST routes too, which reach accounts through the Connect listener:

- an RPC that declares no scope has not been opened to API keys and refuses
  every key, whatever the key carries. The one exception is the host
  interface's `Issue`, which a key carrying any scope reaches: the gateway asks
  it for the capability a solution is handed in the key's place, and what is
  issued carries the key's scopes within what its owner holds at that solution
  ([HOST_INTERFACE.md](./HOST_INTERFACE.md#a-stated-credential-is-issued-its-own-grants-at-one-solution));
- a key is admitted to an RPC when one of its scopes covers one the RPC
  declares, with `*` matching either segment (`invitations:*`, `*:write`,
  `*:*`);
- a key with no scopes has no authority anywhere.

The plain-HTTP routes behind billing and the subscription stream are not RPCs
and declare no scope, so they refuse API keys with `403`.

**An API key cannot create API keys.** Only an interactive session can:
`CreateAPIKey` declares no scope, so admission refuses every key, and the
handler refuses any caller the perimeter did not report as a session before it
checks anything else. A key that could mint would copy itself with no expiry —
accounts cannot see the calling key's own — so a leaked expiring key would
become a permanent one. `api_keys:write` on a key reaches `RevokeAPIKey` only.
Automation that needs a new key gets it from a signed-in session.

Accounts reads a key's scopes from the key's own record when the key is
presented, as a list. The gateway also joins them into one comma-separated
`X-Scopes` for the upstreams that take its word, so each half of a scope is one
name (letters, digits, `.`, `_`, `-`, or a lone `*`): a scope holding `:`, `,`
or whitespace is refused when minted and when a stored key is validated, and
the gateway refuses one holding `,` rather than join it — otherwise it reads
back there as other scopes (`users` / `read,*:*` as the root `*:*`). No
transport gives a session a scope list; `CreateAPIKey` still holds a caller
that carries one to it. A session is otherwise unaffected by
all of this: its authority is RBAC, checked by the handlers and the central
tenant floor.

## Where the tokens live

Both values are secret Codefly workspace configuration, and a group is
delivered whole to every service that declares it:

| Value | Group | Declared by |
|---|---|---|
| `CODEFLY_INTERNAL_TOKEN` | `internal-auth` | frontend, accounts, auth-gateway |
| `CODEFLY_GATEWAY_TOKEN` (and, while rotating, `CODEFLY_GATEWAY_TOKEN_PREVIOUS` with `CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT`) | `gateway-trust` | accounts, auth-gateway |

The gateway token has a group of its own because of what it vouches for (above),
and the frontend declares `internal-auth`. It no longer lets its holder assert
an identity to accounts. The
repository-root test `TestGatewayTokenReachesOnlyAccountsAndTheGateway` fails
if any other service declares a group that carries it. Production environments
must supply independent, high-entropy values.

### Rotating the gateway token

Accounts accepts a previous gateway token beside the current one, comparing
both in constant time, until `CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT`, an
RFC 3339 timestamp such as `2026-03-01T18:00:00Z`; auth-gateway only ever
stamps the current one. At the expiry the old value stops proving anything
whether or not anyone has cleared the slot. Accounts refuses to start while a
previous token is set with an expiry that is missing, unreadable, already
past, or more than 24 hours ahead, and when the previous token equals the
current one. An expiry with no previous token is ignored. Rotate in this order,
letting each step converge before the next:

1. **accounts:** set the new value as `CODEFLY_GATEWAY_TOKEN`, the old one as
   `CODEFLY_GATEWAY_TOKEN_PREVIOUS`, and `CODEFLY_GATEWAY_TOKEN_PREVIOUS_EXPIRES_AT`
   to the time by which step 2 will have converged, and roll accounts. Both
   are accepted until the expiry.
2. **auth-gateway:** set the new value as `CODEFLY_GATEWAY_TOKEN` and roll the
   gateway. What pods still stamping the old value vouch for is accepted
   through the previous slot until they are replaced or the expiry passes.
3. **accounts:** clear `CODEFLY_GATEWAY_TOKEN_PREVIOUS` and its expiry, and
   roll accounts. The old value no longer proves anything. Do this before the
   expiry: an accounts pod that restarts after it with the slot still set
   refuses to start.

Keep the overlap short: until the expiry, the old value is as good as the new
one. When the old value may have been exposed, go straight through all three
steps.

On the first rollout of the release that introduced this expiry, issue a
brand-new gateway token and do not carry the pre-existing one into either
slot: before the `gateway-trust` group existed, the gateway token travelled in
`internal-auth`, which is delivered to the frontend, so it must be treated as
exposed. Set the new value on accounts and auth-gateway together; until a
gateway pod is replaced, the origin and installation it forwards are not
believed. Signed-in requests are unaffected: they authenticate by their bearer.

## Forwarded client addresses

The public gateway trusts `X-Forwarded-For` and `X-Real-IP` only when the TCP
peer belongs to `TRUSTED_PROXY_CIDRS`, supplied through Codefly's `gateway`
workspace configuration. With an empty allowlist, forwarding headers are
ignored. Trusted chains are parsed as IP addresses and walked right-to-left;
the first untrusted hop is the client. Malformed chains and chains longer than
32 hops fall back to the TCP peer.

Accounts never uses `X-Forwarded-Proto` to weaken cookie attributes. Refresh
cookies are always `Secure`, including local development.

## Gateway rate-limit storage

Auth-gateway resolves the Codefly `cache/write` endpoint directly. `REDIS_URL`
can override it for hosted Redis and supports both `redis://` and `rediss://`
URLs, authentication, and database selection. The client uses a bounded pool,
connection/read/write/pool timeouts, TLS 1.2 or newer for `rediss://`, and an
atomic script that assigns expiry only when a counter is created. Connection
errors never log the configured URL or credentials.

Limiter dependency failure is explicit by route class. Authentication,
refresh, and MFA routes fail closed with `503` and `Retry-After`; accepting
those requests without the limiter would reopen brute-force paths. Normal
authenticated application traffic and inbound delivery webhooks fail open to
preserve availability, while service authorization and webhook verification
continue to apply.

MFA login completion also has an independent Codefly-configured attempt budget
per trusted client IP (10/minute locally). The database separately locks each
one-use MFA transaction after five rejected factors, so changing gateway
replicas, protocols, ports, or spoofed tenant headers cannot reset the factor
budget. Unknown, expired, consumed, invalid, and locked transactions return
the same public rejection.

## Gateway probes

`/health` is process-only liveness and never depends on Redis or Accounts.
`/ready` is generated from the exact API route catalog: every referenced
upstream must be configured and accept a TCP connection. Missing, malformed,
or partially unavailable upstream sets return `503`, so orchestration cannot
send traffic to a partially assembled gateway.

## Route generation

Connect routes are generated from protobuf descriptors joined with the shared
RPC policy inventory. Internal-tier methods are excluded during discovery.
REST routes remain opt-in; internal permission-check routing is explicitly
disabled. Envoy forwards only the canonical auth response headers and strips
untrusted auth headers on public routes where `ext_authz` is disabled.
