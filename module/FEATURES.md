# Platform Host — Features

> What this module ships with, what's stubbed, and how it stacks up against
> a multi-tenant SaaS platform. Source-of-truth checklist for both end users
> picking a starter and contributors deciding what to build next.

Last updated: 2026-07-28

---

## Architecture

Two deployment shapes, same business logic:

```
PROD                                   DEV / TEST
─────────────────────────────────────  ─────────────────────────────────────
browser → auth-gateway → api           browser → api
          (validates JWT,                       (in-process Connect+gRPC
           forwards it; the api                  auth interceptors validate
           validates it again and                the bearer token directly)
           reads no identity header)
```

Defense-in-depth: the api validates the bearer JWT itself even when the
auth-gateway ext_authz check is in front. A misconfigured ext_authz check / a direct port-hit cannot
bypass auth. Implemented as `connect_auth_interceptor.go` and
`grpc_auth_interceptor.go`.

CORS lives on the api (not the auth-gateway) because Connect-Web preflights
every POST. Permissive in dev (any localhost origin); production puts
the auth-gateway in front so this code path isn't reached.

### Stack

| Layer        | Choice                                               |
|--------------|------------------------------------------------------|
| Backend      | Go, Connect-RPC + gRPC + grpc-gateway REST (one impl)|
| Frontend     | Next.js 16 (App Router) + Connect-ES + TanStack Query|
| Public site  | Separate Next.js 16 service + repository Markdown     |
| Auth tokens  | Ed25519 JWT, OWASP refresh-token rotation            |
| Identity     | WorkOS / Auth0 / Google / generic OIDC (prod), fixture (dev) |
| Database     | Postgres                                             |
| Cache        | codefly.dev/cache stack for org membership: in-process tier + Redis over the store, 30s TTL, cross-replica invalidation. Revocation, OAuth nonces and rate limits are Redis *state* (noeviction), not cache |
| Secrets      | Vault (signing key + integrations)                   |
| Email        | Resend (prod), log-only fake (dev)                   |
| Billing      | Stripe (checkout, portal, webhook)                   |
| Observability| OpenTelemetry logs/traces/metrics for SigNoz; Sentry errors only |
| Test infra   | Playwright e2e against the real stack via `withDependencies` |

Everything is orchestrated by Codefly: `codefly run service --fixture
dev-admin` resolves the module's service graph and brings up its
services—Postgres + Vault + Redis + object storage + Accounts +
the private auth gateway + frontend—with seed data in one command. Marketing
remains a separate runtime and may be started, deployed, rolled back, or
disabled without changing the authenticated product.

---

## Auth flows

### Fixture (dev / test)

`dev-admin.yaml` seeds 4 users: Sarah Chen (super_admin), Alice (admin),
Bob (member), Carol (member). The local Codefly `identity` configuration
explicitly selects `IDENTITY_PROVIDER=fixture`; an explicit
`--fixture dev-admin` then wires the corresponding fixture allowlist and
renders a one-click user picker. Click → POST `/v1/auth/authenticate` with `{provider:
"email", fixture: {token: "dev-bob"}}`; the backend obtains the subject and email
from the selected fixture rather than trusting request fields, then mints JWTs.
A fixture seeds data only and never overrides an external identity profile.

Used by: every Playwright spec, every contributor running `codefly run`.

### WorkOS / Auth0 / Google (production)

Standard OAuth 2.0 authorization-code flow:

1. User clicks "Sign in with WorkOS" → frontend calls `BeginOAuth`; the backend
   validates the exact redirect allowlist and mints a signed CSRF state bound to
   the provider and redirect URI. The frontend stores it in `sessionStorage` and
   redirects to the provider with a PKCE challenge.
2. WorkOS authenticates the user, redirects back to `/auth/callback?code=…&state=…`.
3. Frontend verifies state matches the stored nonce.
4. Frontend POSTs `{provider: "workos", oauth_code: {code, redirect_uri,
   state, code_verifier}}` to `/v1/auth/authenticate`.
5. The WorkOS adapter JSON-POSTs `grant_type=authorization_code`, the code,
   and PKCE verifier to `/user_management/authenticate`, obtaining the signed
   access token and authenticated user object.
6. Backend `Validator.Validate` verifies the access-token signature, issuer,
   client binding, subject, and organization through WorkOS JWKS; the adapter
   then joins the response's verified primary email.
7. `IdentityResolver.Resolve` upserts the user in Postgres, returns an
   internal Identity.
8. `JWTMinter.Mint` issues our own Ed25519 access + refresh pair.

Switching providers means selecting another Codefly `identity` configuration
profile. Product services keep the same generic configuration contract.

### Generic OIDC (any spec-compliant IdP)

`IDENTITY_PROVIDER=oidc` drives the same discovery-based flow as above for any
OpenID Connect provider — Okta, PingFederate, Azure AD / Entra, Keycloak, or a
plain enterprise IdP — with the standard OAuth 2.0 code-grant exchanger rather
than the WorkOS-specific one. The issuer, JWKS, and token endpoint are read
from the provider's `/.well-known/openid-configuration`; nothing about the IdP
is compiled in (`oidc.OktaConfig` in `pkg/auth/oidc/presets.go` is executable
documentation of one concrete instance).

`IDENTITY_PROVIDER` is the identity's `user_identities.provider` namespace. Use
`oidc` for a single generic IdP; give two distinct enterprise IdPs distinct
values (e.g. `IDENTITY_PROVIDER=okta` and `IDENTITY_PROVIDER=ping`) so they do
not share one `(provider, provider_id)` namespace. A non-preset name is a
generic provider only when you also set `IDENTITY_GENERIC_OIDC=true`; without
that opt-in an unrecognized value (such as a typo of `workos`) fails startup
closed rather than silently building a mismatched stack. The frontend reads the
same `identity` group at request time, so the browser, the OAuth request policy,
and the validated token all agree on the provider — a disagreement is rejected at
login.

`user_identities.provider` is a foreign key into the `identity_providers`
reference catalog, so the provider name must be seeded there or login fails.
Migration 90 registers `oidc`, `auth0`, `okta`, and `ping`; a deployment using a
different generic name adds it via its own migration. Startup verifies the
configured provider is registered and fails closed with a precise error if not,
rather than deferring the foreign-key failure to the first login.

Required Codefly `identity` configuration keys:

| Key                     | Required | Purpose                                                            |
|-------------------------|----------|--------------------------------------------------------------------|
| `IDENTITY_PROVIDER`     | yes      | `oidc`, or a distinct name per IdP (`okta`, `ping`, …)            |
| `IDENTITY_GENERIC_OIDC` | for non-`oidc` names | `true` to enable a generic provider named other than `oidc` |
| `IDENTITY_ISSUER`       | yes      | Issuer URL; discovers JWKS + token endpoint                        |
| `IDENTITY_CLIENT_ID`    | yes      | OAuth client id                                                    |
| `IDENTITY_CLIENT_SECRET`| yes      | OAuth client secret (backend only)                                |
| `IDENTITY_JWKS_URL`     | no       | Pin the key set for IdPs whose discovery document is incomplete or unreachable |
| `IDENTITY_TOKEN_URL`    | no       | Pin the token endpoint for the same reason                        |
| `IDENTITY_AUDIENCE`     | no       | Enforced `aud` (defaults to `IDENTITY_CLIENT_ID`, per standard OIDC) |
| `IDENTITY_EMAIL_CLAIM`  | no       | Email claim name (default `email`)                                 |
| `IDENTITY_ORG_CLAIM`    | no       | Organization-id claim name (default `organization_id`)            |
| `IDENTITY_GROUP_CLAIM`  | no       | Claim a person's groups are read from at sign-in, to feed the teams that follow them (default `groups`) |
| `IDENTITY_AUTHORIZE_URL` | no       | Override the authorize endpoint the sign-in button sends the browser to; discovered from `IDENTITY_ISSUER` when unset |
| `IDENTITY_AUTHORIZE_SELECTOR` | no  | WorkOS AuthKit selector (default `authkit`)                   |
| `IDENTITY_DISPLAY_NAME` | no       | Sign-in button label (frontend)                                    |
| `IDENTITY_SCOPE`        | no       | Authorize scope (default `openid profile email`)                   |

Missing issuer, client id, or client secret fails startup with a precise error
rather than at first login.

### Certifying the client credential

Startup proves the configuration is complete, not that the provider accepts
it: a wrong client secret still boots, and `BeginOAuth` still answers, because
neither touches the token endpoint. The accounts binary answers that question
on demand, from inside its own container:

```bash
./app diagnose token-exchange    # in the accounts container, from its working directory
```

It builds the provider stack exactly as the service does — same configuration
groups, same secret selection, same discovery — and exchanges a sentinel
authorization code through that stack's own exchanger, so it exercises the
endpoint, request shape and credential a real login uses. RFC 6749 orders
client authentication before the grant but does not bind a provider to it, so a
provider that refused only the code is certified against a **negative control**:
the same exchange presenting a random secret of the real one's shape (its prefix,
length and character classes) must be refused as a client. Each run is
therefore one deliberately failed client authentication at the provider, which
a provider that alerts on or rate-limits those will see. It prints one JSON
line and exits without starting the service:

```json
{"check":"token-exchange","verdict":"client-accepted","provider":"workos","status":400,"error":"invalid_grant","control":"client-rejected"}
```

| `verdict`         | Meaning |
|-------------------|---------|
| `client-accepted` | The provider refused only the sentinel code (400 `invalid_grant`) and refused a random secret as a client (`control: client-rejected`): it accepts this client's credential. Client authentication only — not redirect registration, PKCE, or the validation of the token a real code returns. |
| `client-rejected` | The provider refused the client (`invalid_client`, or 401): every login fails at the exchange. Fix the client secret. A 401 from a proxy in the path reads the same. |
| `unproven`        | The provider refused only the code, but answered the random secret alike (`control` says how), so its answer does not show it authenticating the client. |
| `unclassified`    | The provider answered with nothing that proves either; `status` and `error` say what it did answer. |
| `no-answer`       | No HTTP answer: DNS, connect or timeout. |
| `not-configured`  | The configuration does not build a provider stack (the service would refuse to start); nothing was sent. |
| `no-code-flow`    | The configured provider performs no code exchange (fixture, `header-jwt`). |

The output is the whole disclosure: the verdicts, the HTTP status and the OAuth
`error` code, which is passed on only when it has a registered code's shape.
Never the credential, never the provider's response body — from the moment the
diagnostic takes over, the process's stdout and stderr point at the null
device, so not even a log line the exchanger writes reaches the caller. (A line
the generated entry point logs before that, such as an unresolved endpoint, can
precede the result; a caller reads the result line, not the whole output.) It
grants nothing a caller who can exec into the container does not already hold,
and the image gains no HTTP client.

A binary that predates the diagnostic ignores its arguments and would start a
second service, so a caller that cannot know the image's version must not run
it on a guess: the sentinel code, `token-exchange-probe-sentinel`, is a string
constant in every binary that carries the diagnostic, and finding it in the
binary (`grep -qF`) is how to tell without executing anything.

### Token lifecycle

| Stage         | Mechanism                                                       |
|---------------|-----------------------------------------------------------------|
| Access token  | Ed25519 JWT, 3-min TTL, with identity, tenant, role, session, and assurance claims |
| Refresh token | Opaque 256-bit random token, SHA-256 hashed in `sessions`, fixed 7-day absolute family lifetime by default |
| Session idle  | Explicit 24-hour idle expiry by default; successful rotation advances idle expiry but never absolute expiry |
| Device policy | Bounded device metadata, stable family id, whole-device revocation, and configurable active-device cap (default 10) |
| Rotation      | One locked transaction consumes the family, resolves current authorization, and inserts one successor |
| Org exchange  | Authenticated target-only exchange; current membership/roles resolved under the active session lock; same device family and refresh credential |
| Reuse defense | Reuse of a token consumed by rotation revokes every active user session; administrative revocation is not replay |
| Logout        | The browser posts an empty body and its HttpOnly refresh cookie; the middleware moves the cookie's token into the request as it does for refresh, so the family is revoked without the credential ever reaching script. Deny-lists the presented access-token JTI and the verified session, so the access half dies on the strength of who is calling rather than of what the body carried. The response carries the provider's RP-initiated logout URL when there is one — see [Signing out of the identity provider](#signing-out-of-the-identity-provider) |
| Current state | Refresh requires current authorization; database triggers atomically revoke affected families on status, membership/role, platform-role, and verified-MFA changes |

### Signing out of the identity provider

Ending the host session does not end the session at the identity provider. The
provider's own cookie is in the person's browser, so the next sign-in through it
is silent — the person presses "sign out", presses "sign in", and is back in
without being asked anything. Closing that is two independent halves, and a
provider offers each on its own, so each is wired on its own evidence.

**RP-initiated logout (the host asks the client to finish).**
`GetProviderSignOut` (`POST /v1/auth/provider-sign-out`) returns
`end_session_url`: the provider's `end_session_endpoint` with
`post_logout_redirect_uri`, and with the client's `id_token_hint` when it
supplied one or the host's `client_id` when it did not (OpenID Connect
RP-Initiated Logout 1.0 §2 allows that substitution precisely for the case where
no hint is available). The client sends the person's browser there once the
host session has ended.

It is a **separate public call**, not a field on the `Logout` response, for two
reasons. `saas.accounts.v1` is additive: an RPC's response type is never changed
([CONTRACT_VERSIONING.md](./CONTRACT_VERSIONING.md)), and `Logout` has always
answered `google.protobuf.Empty`, so every client generated against it would
have to be rebuilt. And asking separately sequences better — a client can hold
the URL *before* it signs out, so it has somewhere to send the person the moment
the session ends, and it is not presenting a bearer that the very call it is
making has just revoked. Public for the same reason `GetJWKS` is: everything it
answers with — the deployment's client id, its registered post-logout redirect —
is already public.

The hint is **client-supplied** and the host stores no provider `id_token`: it
has no other use for one, and retaining a provider credential to hand back later
is a liability rather than a feature. The redirect is **never** taken from the
request — the provider requires it to be registered, and reading it from the
caller would make this host's own sign-out an open redirect — so it is the
deployment's `IDENTITY_POST_LOGOUT_REDIRECT_URI`.

`end_session_url` is empty when the provider publishes no `end_session_endpoint`
(and on the development fixture, which has no provider session at all). A client
reads an empty value as "nothing further to do", never as a failure. The
endpoint comes from the provider's discovery document, or from an explicit
`IDENTITY_END_SESSION_URL` pin for a provider configured from a preset rather
than from an issuer; the boot says which, and says so when there is none.

**Back-channel logout (the provider tells the host).** `POST
/v1/auth/backchannel-logout` accepts an OpenID Connect back-channel logout token
and revokes every host session of the person it names, including each session's
access half. The route is unauthenticated at the perimeter and that is correct:
the caller is the provider's back channel, which holds no session here, and the
signed logout token *is* the credential — verified against the provider's JWKS
with the same key material, issuer and audience binding that admits a sign-in,
plus the checks that separate a logout token from every other token the same
issuer signs (an `events` claim carrying the back-channel logout event, a `sub`
or `sid`, **no** `nonce` — which is how an id_token substituted for a logout
token is detected — and an `iat` within two minutes, so a token the provider
gave no `exp` is not replayable for ever).

The route is mounted only when the configured provider can verify such a token,
so a deployment without one exposes no such surface rather than one whose only
honest answer is a refusal. Two answers are deliberate and worth knowing:

- a token for an identity this host has never seen revokes nothing and answers
  **200**, because the provider is entitled to send one and whether this host
  knows that person must not be learnable from the response;
- a token naming only the provider's `sid` answers **501**. Nothing here records
  a provider session id, so no host session can be matched to it, and answering
  200 would tell the provider the sessions are gone when they are not.

Replay is not tracked by `jti`: revoking an already-revoked session changes
nothing, so the operation is idempotent by construction and the `iat` bound is
what limits a token's life. There is no table behind this endpoint.

---

## Authorization model

Two orthogonal axes:

- **Org role** (per-org): owner / admin / member.
- **Platform role** (global): super_admin / billing / support / "" (none).

Backend gates resources via helpers in `pkg/adapters/auth.go`:

| Helper                          | What it enforces                                       |
|---------------------------------|--------------------------------------------------------|
| `requireAuth(ctx)`              | A valid user id is in the wool context                 |
| `requireOrgMember(ctx, orgID)`  | Caller is a member of orgID (Redis-cached, 30s TTL)    |
| `requireOrgAdmin(ctx, orgID)`   | Caller is admin/owner of orgID, or super_admin globally|
| `requireTeamAdmin(ctx, teamID)` | Caller is admin/owner of the team's parent org         |
| `requirePlatformAdmin(ctx)`     | Caller has any non-empty platform role                 |
| `requireSelfOrPlatformAdmin(ctx, target)` | Caller acts on themselves OR is platform-admin |

Frontend mirrors with a `<RoleGate require="admin">` component and
`useCanAccess()` hook. UI gating prevents flash-of-admin-content for
non-admins; **server is still authoritative**.

### Public Connect/gRPC procedures (no auth required)

```
/saas.accounts.v1.AuthService/Authenticate
/saas.accounts.v1.AuthService/BeginOAuth
/saas.accounts.v1.AuthService/BeginWebAuthnMFAChallenge
/saas.accounts.v1.AuthService/CompleteMFAChallenge
/saas.accounts.v1.AuthService/CompleteWebAuthnMFAChallenge
/saas.accounts.v1.AuthService/RefreshToken
/saas.accounts.v1.AuthService/Logout
/saas.accounts.v1.AuthService/GetJWKS
/saas.accounts.v1.BillingService/ListPublicPlans
/saas.accounts.v1.IntrospectionService/GetServiceInfo
/saas.accounts.v1.InvitationService/InspectInvitation
/saas.accounts.v1.UserService/RegisterUser
/saas.accounts.v1.UserService/Version
/saas.accounts.v1.WaitlistService/GetAcquisitionStatus
/saas.accounts.v1.WaitlistService/Join
/saas.accounts.v1.WaitlistService/Verify
```

This list is projected from protobuf `method_policy` exposure and pinned by
catalog tests. All other RPCs, including `AuthService/SwitchOrganization`,
require a valid bearer JWT. Public REST endpoints outside the Connect/gRPC mux
are explicit catalogued extensions rather than implicit bypasses.

---

## Feature inventory

Legend: ✅ implemented in starter source · 🟡 partial / scoped · ❌ not
implemented. These labels are design inventory, not deployed or externally
attested behavior. The machine-readable production claim model and its default
readiness view are documented in `TRUST_CAPABILITIES.md`.

New capability claims use one of
`implemented_e2e|component_only|experimental|placeholder|planned|not_supported`.
`implemented_e2e` requires a linked route or API, durable state, and journey or
contract test. Existing inventory rows retain the older visual legend until
their next owning change.

### Product measurement

| Capability | Status | Evidence |
| --- | --- | --- |
| Canonical product-event envelope and 52-event registry | `component_only` | [proto](services/accounts/proto/saas/analytics/v1/events.proto), [registry](services/accounts/code/pkg/analytics/registry.json), and [contract tests](services/accounts/code/pkg/analytics/registry_test.go) |
| Transactional analytics outbox and leased export | `component_only` | [outbox](services/accounts/code/pkg/analytics/outbox.go), durable `job_messages`, and [idempotency/export tests](services/accounts/code/pkg/analytics/outbox_test.go) |
| PostHog/no-op/memory adapters | `component_only` | [adapter](services/accounts/code/pkg/analytics/posthog.go) and [transport tests](services/accounts/code/pkg/analytics/posthog_test.go); production mode is disabled by default |
| Consent-gated browser analytics, attribution, and aliasing | `component_only` | [browser contract](services/frontend/code/src/lib/analytics/browser.ts) and [consent/shared-device tests](services/frontend/code/src/lib/analytics/browser.test.ts); consent UI is owned by its companion feature |
| Usage catalog, history, and customer billing view | `component_only` | [`UsageService` API](services/accounts/proto/saas/accounts/v1/usage.proto), durable `usage_events`, [Postgres tests](services/accounts/code/pkg/infra/postgres_usage_test.go), and `/admin/billing`; automated provider reconciliation remains planned |
| Activation and subscription-revenue semantics | `component_only` | [metric functions and exact fixtures](services/accounts/code/pkg/metrics) |
| Founder/growth/product/finance/success/engineering dashboard pack | `experimental` | [versioned executable SQL pack](services/accounts/code/pkg/metrics/dashboard_pack.json) and [`measurement-pack` deployment bundle](services/accounts/code/cmd/measurement-pack); cross-domain value materialization remains deployment work |
| Operational SLO and alert pack | `component_only` | [executable PromQL pack](services/accounts/code/pkg/metrics/slo_pack.json), [OTel worker instruments](services/accounts/code/pkg/jobs/telemetry.go), [durable queue monitor](services/accounts/code/pkg/jobs/operations_telemetry.go), and [runbooks](MEASUREMENT_RUNBOOKS.md) |

### Authentication & sessions

| Feature                             | Status | Notes                                                            |
|-------------------------------------|--------|------------------------------------------------------------------|
| OAuth code-grant (WorkOS/Auth0/Google) | ✅  | Generic Codefly `identity` capability with provider-specific exchange adapters |
| Password login                       | ❌    | Intentional — provider-only; account recovery routed via OAuth    |
| Fixture login (dev)                 | ✅    | Click-to-login in dev mode; not exposed in prod build            |
| MFA (passkeys + TOTP + recovery)    | ✅    | WebAuthn with exact RP/origin policy and encrypted credential state; durable one-use login challenges and recent AAL2 step-up |
| Refresh-token rotation              | ✅    | OWASP family revocation on reuse. The credential never leaves as readable content: every authentication-completing surface — REST and Connect alike — moves it into the scoped HttpOnly SameSite=Strict cookie and strips the field, with one declared exemption, the OAuth 2.1 token endpoint, whose caller is a registered client and whose body carrier is the protocol's |
| Session list + revoke               | ✅    | Stable per-device family ids, device context, idle/absolute expiry, whole-family revoke |
| Session lifetime policy             | ✅    | Configurable fixed absolute TTL, idle TTL, and serialized active-device cap |
| Logout                              | ✅    | Revokes the presented device family, the presented access token and the verified session's access half; the browser's cookie is the credential carrier, so an empty body is a complete sign-out |
| RP-initiated logout                 | ✅    | `GetProviderSignOut` returns the provider's `end_session_endpoint` with `id_token_hint`/`client_id` and the deployment's registered `post_logout_redirect_uri`; empty when the provider publishes none. A separate additive call rather than a field on `Logout`, whose response type `saas.accounts.v1` may not change |
| Back-channel logout                 | ✅    | `POST /v1/auth/backchannel-logout` verifies the provider's logout token against its JWKS and revokes every host session of the named subject, access half included. Mounted only when the provider can verify one. A `sid`-only token answers 501: provider session ids are not recorded |
| OAuth state / CSRF                  | ✅    | Server-signed state bound to (provider, redirect_uri), single-use: the nonce is consumed on first verification and the state is refused when single use cannot be recorded |
| OAuth PKCE                          | ❌    | Comments mention PKCE but exchanger uses `client_secret` (acceptable for confidential server-side; PKCE adds defense for SPA-driven flows) |
| Account lockout (failed attempts)   | ❌    | No counter on user table                                         |
| Email verification                  | 🟡    | `email_verified` flag stored; no flow that issues + checks       |
| Password reset                      | ❌    | No password ⇒ no reset                                           |
| Device fingerprinting               | ❌    | Deliberately not an auth signal; device description is display-only |

### Identity & users

| Feature                  | Status | Notes                                                                          |
|--------------------------|--------|--------------------------------------------------------------------------------|
| User registration        | ✅    | `RegisterUser` (provider-based; JIT during first login)                        |
| Profile (name, avatar)   | ✅    | Free-form `profile_data` JSON map                                              |
| Multiple linked identities | ✅  | Same user can have WorkOS + Google linked; lookup via `(provider, sub)`        |
| Add identity             | ✅    | `AddIdentity` — the caller's own account only; no platform role links an identity to another user      |
| Find by identity         | ✅    | `FindUserByIdentity` — platform-admin only (security fix 2026-04-25)           |
| List identities          | ✅    | `ListUserIdentities` — gated to self or platform-admin (security fix 2026-04-25) |
| Account deletion request | ❌    | Request/status scaffolding fails closed until a complete deletion, retention, provider-cleanup, and legal-hold workflow is wired |
| Privacy export           | ❌    | Requests and their execution are durable, leased, and receipt-gated ([JOBS.md](./JOBS.md#privacy-workflow-adapter)); fails closed until a complete secure-artifact adapter is wired |
| Verified privacy delete  | ❌    | The durable job and its per-step receipts are in place; no adapter ships, so dataset/provider inventory, retention authority, and legal-hold handling stay adopter work |

### Multi-tenancy (orgs / teams)

| Feature                      | Status | Notes                                                                  |
|------------------------------|--------|------------------------------------------------------------------------|
| Organizations                | ✅    | Create (gated by `ORGANIZATION_CREATION`) / get / list / rename and change slug / delete (archive: credentials and grants revoked, members removed, history kept) |
| Members + roles              | ✅    | owner / admin / member (built-in roles); role changed inline from the members table |
| Teams within orgs            | ✅    | Create / list members; team admins                                     |
| Invitations                  | 🟡    | Hashed seven-day credential, member/admin roles, email/auth handoff, acceptance, resend cooldown, revoke, queued delivery state, and an accept link handed to the administrator (`CreateInvitation`, `IssueInvitationLink`) so an invitation never depends on email; a second invitation to an address with a pending one, or to an existing member, is refused as `AlreadyExists`, accepting never rewrites an existing member's role, and acceptance serializes with deleting the organization (administration lock, then membership) and admits nobody into an archived one; provider delivery projection and scheduled reminders are not included |
| Org branding                 | 🟡    | Logo + name stored; update RPC missing                                 |
| Transfer ownership           | ❌    | No explicit RPC; only role reassignment                                |
| Leave org                    | ✅    | `LeaveOrganization`; the sole member and the last administrator of a shared organization are refused |
| Platform organization view   | ✅    | `/admin/platform/organizations`: every organization, its roster, create for a named owner, edit, delete |
| Org switcher (multi-org user)| ✅    | Generated `SwitchOrganization` exchange; signed session context drives the switcher in the product sidebar and all tenant-scoped queries |
| Org-scoped subdomain         | ❌    | All routing is `app.example.com/admin/...` not `<org>.example.com`     |

### Acquisition, onboarding & activation

| Feature | Status | Notes |
|---------|--------|-------|
| Signup modes | ✅ | Server-enforced `open_signup` (default), `invite_only`, `approval_required`, and `closed` |
| Public waitlist | 🟡 | Enumeration-safe case-folded join, honeypot, public rate limit, optional verification, and source/campaign/referral capture; self-service suppression/deletion is not included |
| Waitlist administration | 🟡 | Platform-admin search/filter, notes/tags, individual approve/reject/invite, authorization, and audit events; batch actions, CSV, and retention automation are not included |
| Auth conversion | ✅ | Existing accounts continue; new accounts are gated by mode and approved/invited email, then attribution is converted |
| Onboarding contract | ✅ | Generated canonical step enum and explicit protobuf-to-UI transform; organization-scoped flow/version state |
| Required setup | ✅ | Organization configuration is server-authoritative and mounted as the required gate |
| Optional checklist | ✅ | Invitation, plan, and API-key steps deep-link to their real product surfaces and remain resumable/skippable |
| Product activation | ✅ | Versioned organization milestone separate from checklist completion |

Onboarding flow `starter_activation` version `1` preserves its own progress
instead of reinterpreting legacy user-global rows. A generated product records
its core value milestone with `RecordProductActivation`; additional milestone
names can use the same organization/flow/version record without changing the
starter checklist.

Invitation credentials are random, expiring, and SHA-256 hashed at rest. The
plaintext appears only in the transactional delivery command and the initial
email URL; it is never returned from `CreateInvitation`. The frontend captures
the query credential into a short-lived HttpOnly, SameSite cookie, immediately
redirects to a redacted URL, sets `no-referrer`, and clears the cookie after
acceptance. **Acceptance does not depend on that cookie outliving the
sign-in.** The cookie lives fifteen minutes, which a sign-up, an MFA enrolment
or a passkey ceremony outlasts, so `InspectInvitation` reports the
invitation's own id and the page sends the person back through
`/invitations/accept?id=…` — the same path an in-app invitation notification
uses. The id is no credential: accepting by it requires a signed-in account
whose primary email matches the invitation's, exactly as `InspectInvitationById`
does. A request that reaches the acceptance route with neither credential is
refused as a link that timed out in this browser, never as an invalid
invitation. Acceptance always re-resolves the authenticated primary email and
performs the membership/status transition in one tenant transaction. Ordinary
invitations allow only `member` or `admin`; ownership transfer remains a
separate, unimplemented high-assurance operation.

### RBAC / permissions

| Feature                | Status | Notes                                                                                |
|------------------------|--------|--------------------------------------------------------------------------------------|
| Built-in roles         | ✅    | Org: owner/admin/member · Team: owner/admin/member · Platform: super_admin/billing/support |
| Custom roles           | ✅    | `CreateRole` / `AssignRole` with arbitrary permission strings                        |
| Permission matrix      | ✅    | `CheckPermission(subject, action, resource)`                                         |
| Bootstrap super_admin  | ✅    | First login matching `BOOTSTRAP_ADMIN_EMAIL` becomes super_admin; self-disarms forever |
| Fine-grained scopes    | 🟡    | API keys carry scope strings (read from the key's own record when accounts validates it); not enforced at handler level (gap) |
| ABAC / row-level rules | ❌    | Not modeled                                                                          |

### Background work

| Feature | Status | Notes |
|---------|--------|-------|
| Shared inbox/outbox contract | ✅ | Product-neutral `saas.jobs.v1` protobuf; Codefly-generated Go and TypeScript types |
| Durable message schema | ✅ | Exact-byte envelopes, tenant/subject/global scope, attempts, schedules, replay lineage, append-only transitions |
| Database state machine | ✅ | Finite transitions, immutable terminal history, fencing fields, attempt budgets, cross-layer parity tests |
| Transactional producers | ✅ | Generated enqueue contract, deterministic exact-retry fingerprint, collision-free ordering keys, and business-transaction outbox atomicity |
| Worker database isolation | ✅ | Function-only tenant enqueue plus grant-limited `app_job_worker`; no request payload reads or worker product-table access |
| Generic execution runtime | ✅ | Generated worker commands plus atomic claim, heartbeat, retry, recovery, fencing, ordering, and dead-letter operations |
| Worker lifecycle and telemetry | ✅ | Generic polling runtime, redacted typed failures, queue-only metrics, per-poll/job traces, and deadline-based graceful shutdown |
| Job operations | ✅ | Super-admin payload-free queue/job/history UI plus recent-MFA, idempotent, audited dead-letter replay copied inside PostgreSQL |
| Workload convergence | 🟡 | Stripe, outbound webhooks, and transactional email use generated generic job adapters; exports and approvals follow |

The persistence, producer, lifecycle, operations, Stripe, outbound-webhook, and
email adapter contracts are ready. Remaining workers migrate independently;
see `JOBS.md` for the exact boundary and sequencing.

### Billing (Stripe)

| Feature                      | Status | Notes                                                            |
|------------------------------|--------|------------------------------------------------------------------|
| Checkout sessions            | ✅    | Catalog-key-only request; stable idempotency key; server-owned redirects/trial/tax/currency |
| Customer portal              | ✅    | Server-owned return origin; stable idempotency key                |
| Plans (DB-modeled)           | ✅    | Price IDs, checkout availability, trial, currency, and tax policy are server-owned |
| Subscriptions                | ✅    | Track active/trialing/past_due/canceled                          |
| Webhook signature verify     | ✅    | Exact raw body HMAC-verified before durable acknowledgment        |
| Durable webhook inbox        | ✅    | Generated protobuf retains exact raw body + Stripe metadata before fast `2xx` |
| Webhook retries/idempotency  | ✅    | Generic atomic dedup, leased worker, fencing, backoff, dead letters, replay |
| Out-of-order convergence     | ✅    | Hydrates current Stripe state; org-serialized monotonic projection |
| Billing mutation auth        | ✅    | Owner/admin or delegated `billing:write`, plus mandatory recent AAL2 |
| Worker database isolation    | ✅    | `app_job_worker` owns lifecycle; grant-limited `app_billing_worker` owns product projection |
| Trial periods                | ✅    | Stripe-driven; status mirrored locally                           |
| Dunning emails               | 🟡    | `payment_failed` queues an exact rendered email on the generic retry/dead-letter runtime; in-app prompts remain |
| Usage metering               | ✅    | Internal consumption plus tenant-authorized catalog/history APIs, immutable receipts, tenant RLS, and atomic monthly hard caps |
| Usage-based invoicing        | 🟡    | Meter reconciliation and Stripe usage reporting are not wired yet |
| Invoices                     | ✅    | Connect invoice list plus hosted-detail/PDF links                 |
| Tax (sales tax / VAT)        | 🟡    | Stripe Tax can be enabled; no local tax config UI                |
| Proration on plan change     | ✅    | Handled by Stripe automatically                                  |
| Refunds                      | ❌    | Manual via Stripe dashboard only                                 |

### Notifications

| Feature                | Status | Notes                                                               |
|------------------------|--------|---------------------------------------------------------------------|
| In-app notifications   | ✅    | DB-backed, actionable, list / mark-read / unread-count; optional writes honor the user opt-out |
| In-app banner          | ✅    | Active-tenant unread selection, current-action authorization, shared kit Banner; see [NOTIFICATIONS.md](NOTIFICATIONS.md) |
| SSE notification stream| ✅    | `/api/notifications/stream` Server-Sent-Events                      |
| Email transactional    | ✅    | Invitation and billing emails use a generated transactional outbox and isolated worker |
| Email templates        | ✅    | Versioned DB catalog; strict variable resolution, HTML escaping, and immutable rendered job payloads |
| Resend delivery events | ✅    | Exact-body Svix verification, stale/tamper rejection, durable `svix-id` dedup, PII-minimized history, monotonic invitation projection |
| User notification prefs| 🟡    | Optional in-app and product/marketing/digest email policy is enforced; per-workflow overrides and unsubscribe are not yet available |
| Outbound webhooks      | ✅    | Generated transactional outbox, Vault keys, SSRF-safe exact-body signing, generic fenced retries/dead letters, replay |
| Resource follows       | ✅    | Follow/Unfollow, catalog-gated event fan-out, read-time visibility and action reauthorization (#713, #721, #722, #727); producer reachability depends on composition |
| Push notifications     | ❌    | No web/mobile push implementation or user-facing control            |
| SMS notifications      | ❌    | Sender interface and E.164 validation prepared; no provider, enrollment or delivery |
| Slack / Teams hooks    | 🟡    | Internal ops Slack exists; bot transport/signature verification prepared but tenant installation and delivery remain open in #838. No Teams provider |

### Audit log

| Feature                | Status | Notes                                                              |
|------------------------|--------|--------------------------------------------------------------------|
| Durable event emit     | ✅    | Audit row + delivery history + generated webhook jobs commit atomically; no lossy process queue |
| Event types            | ✅    | Namespaced `saas.*`: saas.auth.login, saas.user.registered, saas.org.created, saas.role.assigned, etc. |
| Multi-field filter     | ✅    | By org, actor, action, resource, time range                        |
| Cursor pagination      | ✅    | Stable across writes                                               |
| Retention purge job    | 🟡    | Configurable database purge policies exist; provider data, backups, holds, receipts, and production execution evidence do not |
| Export (JSON/CSV)      | ✅    | `audit_export.go`                                                  |
| Impersonation tracking | ✅    | Records both real actor + viewed-as user                           |
| Replay / event sourcing| ❌    | Audit log is read-only history; not used to reconstruct state      |

### Admin panel

| Feature                | Status | Notes                                                              |
|------------------------|--------|--------------------------------------------------------------------|
| User search & CRUD     | ✅    | Platform-admin can suspend / unsuspend / delete                    |
| Impersonation          | ✅    | Mints session with `acting` claim; banner shown to impersonator    |
| Sessions list          | ✅    | Active device families with description, activity, and both expiries |
| Entitlements           | ✅    | Per-org plan → feature mapping with overrides                      |
| Webhooks (system view) | ✅    | List + delete from admin                                           |
| Time-bound impersonation | ✅  | Access tokens are capped at five minutes by default                 |
| Audit log viewer       | ✅    | Same UI as user-facing log, super-admin sees all orgs              |
| Data sources           | ✅    | Connect a repository, edit what a connected source fetches in place (branch, paths, file types — `UpdateSource`, #1181), reconcile, reconnect, remove; collection read grants beside it |

### Compliance & legal

| Feature                  | Status | Notes                                                            |
|--------------------------|--------|------------------------------------------------------------------|
| Privacy export artifact  | ❌    | Expiry is enforced on read and swept from storage, but the UI stays disabled until secure storage, subject binding, and completeness are verified |
| Verified data deletion   | ❌    | UI disabled until dataset rules, blockers, provider cleanup, retained records, and receipts are complete |
| Audit purge configuration| 🟡    | Starter database policy only; deployment retention is adopter-owned and must be evidenced |
| Terms acceptance         | ✅    | Versioned authenticated evidence, separate from optional tracking choices |
| Purpose consent          | ✅    | Necessary, analytics, and marketing choices with policy version, context, timestamp, and withdrawal |
| Legal routes             | ✅    | `/legal/terms` and `/legal/privacy`; production operator content must be configured and legally reviewed |
| Optional SDK gating      | ✅    | Analytics and marketing default off; `consentchange` is emitted immediately on grant or withdrawal |
| Assurance evidence       | ❌    | No certification or attestation ships with the starter           |

The unconfigured legal routes show a technical placeholder, not legal advice.
`NEXT_PUBLIC_LEGAL_ENTITY_NAME`, `NEXT_PUBLIC_LEGAL_CONTACT_EMAIL`,
`NEXT_PUBLIC_LEGAL_TERMS_CONTENT`, and `NEXT_PUBLIC_LEGAL_PRIVACY_CONTENT` must
all be configured before Terms can be accepted, and adopters must legally review
the supplied content for their product and jurisdictions. Anonymous browser
preferences are used only to fail optional SDKs closed; they are not treated as
authenticated legal evidence.

The dev placeholders are opt-in and safe-by-default: they apply only when
`NEXT_PUBLIC_LEGAL_DEV_PLACEHOLDER` is truthy at build time, which `next.config.mjs`
derives from the Codefly fixture boundary — so the local fixture stack gets a
usable Terms gate with zero config, while a real deploy (which never builds under
a fixture) defaults to the enforced gate rather than silently shipping placeholder
terms. Because `NEXT_PUBLIC_*` values are inlined at build time, a production build
that omits the four operator vars ships an un-acceptable gate; the `build` script
runs `scripts/check-public-legal-env.mjs` to warn when that happens.

### Frontend (Next.js)

The FE is intentionally MVC-style: most pages are thin shells around
library components in `src/features/<area>/ui/`, so consumers can swap
implementations without rewriting the route handlers.

| Surface                | Pages                                                                          |
|------------------------|--------------------------------------------------------------------------------|
| Auth & acquisition     | `/auth/login`, `/auth/callback`, `/invitations/accept`, `/waitlist`, `/waitlist/verify` |
| Legal                  | `/legal/terms`, `/legal/privacy`                                                 |
| Dashboard (every user) | `/`, `/notifications`, `/onboarding`, `/settings/{mfa,notifications,data,privacy}` |
| Subscription           | `/admin/billing`, `/admin/billing/success`                                     |
| Org admin (`/admin/*`) | `users`, `organizations`, `teams`, `roles`, `invitations`, `api-keys`, `audit-log`, `webhooks`, `entitlements`, `billing` |
| Platform admin         | `/admin/platform/{admins,waitlist}`, `/admin/sessions`           |
| Docs                   | `/docs/sdks`, `/docs/compliance`                                               |

### Marketing (Next.js, separate deployable)

The public service owns apex/`www` content and never imports product sessions,
dashboard packages, server secrets, tenant data, or database stores. It ships
home, product, use-case, pricing, company, contact, blog, docs, changelog,
security, legal, consent, accessibility, maintenance, 404, and error surfaces.
Content comes from a strict repository Markdown provider; drafts and scheduled
items are excluded from routes, feeds, search, and indexing.

Public pricing is fetched from `GET /v1/public/plans`, a sanitized projection
of the accounts plan catalog. Marketing does not define prices, currencies,
intervals, trials, limits, or checkout eligibility. A catalog outage produces
an explicit degraded CTA while cached public content and readiness remain
available.

Brand, domains, locales, contacts, acquisition mode, attribution fields, and
public plan visibility come from validated `public/site.config.json`. The
checked-in values are unmistakable development fixtures, and strict production
readiness rejects placeholder claims, domains, contacts, or disabled indexing.
See `services/marketing/README.md` for deployment, caching, disablement, and
extraction contracts.

### Tests

| Layer       | Coverage                                                                |
|-------------|-------------------------------------------------------------------------|
| Unit (Go)   | Auth/identity/business — `*_test.go` per package                        |
| Integration | ext_authz↔backend gateway, audit retention, billing handler             |
| e2e (Playwright) | 32 specs across 8 files (login, navigation, admin-flow, webhooks, auth-boundary, revocation, command-palette, sdk-smoke), full stack via `withDependencies` (~54s warm, ~2min cold) |
| Coverage gates | None enforced today                                                  |

### Observability

| Feature        | Status | Notes                                                           |
|----------------|--------|-----------------------------------------------------------------|
| Structured logs| ✅    | `wool` everywhere; user/org/action context auto-attached         |
| Audit trail    | ✅    | Separate from app logs; queryable                                |
| Metrics        | ✅    | Job-worker OTel instruments, durable queue projections, and Go runtime and request metrics pushed over OTLP to the HTTPS operations intake |
| Tracing        | ✅    | Accounts and auth-gateway export OTLP to the HTTPS operations intake, whose address the platform delivers as `OTEL_EXPORTER_OTLP_ENDPOINT`, for the designated SigNoz backend |
| Error tracking | ✅    | Explicit fail-closed Sentry mode for server/browser errors; trace sampling is fixed at zero |
| Dashboards     | 🟡    | Versioned provider-neutral business dashboard pack; [SigNoz provisioning remains unsupported pending a pinned service qualification](SIGNOZ_PROVISIONING.md) |

---

## Comparison: multi-tenant SaaS platform

A reference set ("absolute must" features for a top-tier starter) and where
this module currently sits. Sources of comparison: Cal.com, Trigger.dev,
Supabase, Plain, Linear-style internal tools, the better Vercel/Next
starters, and large-scale enterprise SaaS expectations.

### Must-have (table stakes)

| Feature                                    | This module | Best-in-class      |
|--------------------------------------------|-------------|--------------------|
| OAuth login (multiple providers)           | ✅          | Same               |
| Email/password login                       | ❌          | ✅ (most starters keep both) |
| MFA enforced on sensitive ops              | ✅          | 🟡 `requireMFA` gates billing, GDPR delete, impersonation, organization deletion, waitlist review, the role/scope/principal grants (creation and revocation) and the platform-admin mutations (suspend, unsuspend, session revoke, entitlement override). Fail-closed for a privileged actor — any platform role, or ownership of the request's organization — where not being enrolled is a refusal, not a pass; opt-in per user for every other member, which an ENROLLED organization admin now meets on the grant paths (see below). **The method policy still declares `MFA_REQUIREMENT_NONE` for the newly gated methods, so the policy/handler lockstep gate does not yet demand it** — see the note below |
| Multi-org tenancy                          | ✅          | Same               |
| Org invitations                            | ✅          | Same               |
| RBAC (built-in roles)                      | ✅          | Same               |
| Audit log                                  | ✅          | Query/export implementation; deployment retention remains adopter-owned |
| Stripe checkout + portal                   | ✅          | Same               |
| Webhook (inbound from Stripe, signed)      | ✅          | Same               |
| Outbound webhooks (customer endpoints)     | ✅          | ✅ — plus Vault rotation, SSRF-safe egress, generated generic multi-replica outbox |
| Email (transactional, templated, dev-mode) | ✅          | Same               |
| Verified privacy export + delete           | ❌          | Requires secure artifacts, complete dataset/provider adapters, retention authority, and end-to-end evidence |
| Admin impersonation                        | ✅          | 🟡 (Cal.com has it; many starters don't) |
| API keys with scopes                       | ✅          | ✅ (2026-04-25 fix: `requireScope` enforces `resource:action` patterns + wildcards on API-key callers; JWT callers bypass via RBAC) |
| OpenAPI / TS client autogen                | ✅          | ✅ (Connect-ES is more typesafe than fetch-based clients) |
| Real-stack e2e tests                       | ✅          | 🟡 (most starters mock — we're ahead) |

**What the MFA row does not yet have.** `module/services/accounts/proto/.../*.proto`
declares each method's `mfa:` requirement, and
`pkg/adapters/rpc_policy_lockstep_test.go` holds handlers to what their policy
declares. The methods gated in this change still declare `MFA_REQUIREMENT_NONE`, so
the gate is satisfied by them either way and a later edit could remove the gate
without reddening anything. `pkg/adapters/privileged_mutation_factor_test.go` is the
stopgap: it reads the source and requires the gate, before the mutation, for every
method on an explicit list. Aligning the declarations is the durable fix and is owed;
it is a descriptor change, so it moves the contract digests and the published client
and wants its own verified regeneration.

Ordinary tenant mutations — dashboards, teams, invitations, notifications, user
settings — are deliberately NOT gated. Whether a second factor belongs there is a
product decision about an operator's whole roster, not a property of this host.

**Who the gated set actually reaches, which is wider than "privileged actor".** The
role, scope and principal grants admit an organization ADMIN as well as an owner, and
`requireMFA` is fail-closed only for a privileged actor — for everyone else it keeps
the pre-existing opt-in rule, which refuses an ENROLLED member without recent
evidence. So an enrolled org admin who has not stepped up recently is now refused on
`AssignRole`, `RevokeRole`, `GrantScope`, `RevokeScope`, the role CRUD and
`CreateAgentPrincipal`, where before this change nothing asked. That is intended —
with one exemption: a `GrantScope` of a role whose every permission is a `read`
(a collection shared with a member or a team) asks for no factor, because the
subject gains nothing the factor protects; what is exempted is what the store says
the role grants, never its name, and an unknown role is gated like any other
(`roleGrantsOnlyReads`). When the gate does refuse, the frontend answers with a
step-up (`step_up=1&next=<here>` on the sign-in page), not a bare error —
granting authority inside a tenant is not an ordinary tenant mutation, whoever does
it — and it is stated here because an operator reading only the paragraph above would
not predict the refusal. An admin who has enrolled nothing is still admitted, so no
roster is forced to enrol by this change alone.

Containment actions carry the same requirement: `SuspendUser`, `RevokeSession` and
`RevokePrincipal` need fresh factor evidence, so a responder acting on a compromise
steps up first. A runbook for those operations should say so, because the refusal
arrives at the least convenient moment by design.

### Nice-to-have (differentiators)

| Feature                                        | This module | World-class       |
|------------------------------------------------|-------------|-------------------|
| Entitlements (plan → feature gates)            | ✅          | 🟡 (many use Stripe metadata — ours is first-class) |
| In-app notifications                           | ✅          | Same              |
| SSE / real-time                                | ✅          | 🟡 (often WebSocket; SSE is simpler & sufficient) |
| Dark mode                                      | ✅          | Same              |
| Sidebar navigation + breadcrumbs               | ✅          | Same              |
| Onboarding checklist                           | ✅          | Same               |
| Org-scoped subdomains (`acme.example.com`)     | ❌          | ✅ (multi-tenant best practice for B2B) |
| Custom SSO (SAML / OIDC dynamic clients)       | ✅          | ✅ (2026-04-25: SSOAdminService + /admin/sso self-serve WorkOS Admin Portal flow with stub-mode for dev) |
| Webhooks UI (test event, replay, signing key)  | ✅          | ✅ (Stripe-style; v2 added 2026-04-25: replay, rotate-secret, deliveries inspector) |
| API rate limiting per org/key                  | ✅          | ✅ (2026-04-25: Redis-backed fixed-window limiter on Connect + gRPC; X-RateLimit-* headers exposed via CORS + low-budget banner on FE) |
| Usage metering + billing UI                    | ✅          | ✅ (catalogued tenant-RLS event ledger, atomic quota consumption, UTC history, headroom, forecast, and billing/admin UI) |
| Status page / system health                    | ❌          | ✅                |
| Internationalization (i18n)                    | ❌          | 🟡                |
| Mobile-responsive admin                        | 🟡          | ✅                |
| Keyboard shortcuts (cmd-k command palette)     | ✅          | ✅ (2026-04-25 fix: cmd/ctrl+K opens; role-gated nav + super_admin user search; debounced async) |
| Activity feed (in-app)                         | 🟡          | ✅ (audit log is queryable but not user-facing UI yet) |

### "Best in the world" additions (beyond table stakes)

These are what separate a top-tier from a typical starter. Roughly
prioritized by leverage:

1. **Cmd-K command palette** — search users, orgs, audit log, navigate
   anywhere. Single biggest UX upgrade for admin-heavy products.
2. **Webhooks dashboard with replay** — Stripe-style "Last Delivery"
   with response body / status code / replay button. Customer-trust
   accelerator.
3. **API rate limiting + key scopes enforced** — prerequisite for any
   product that exposes its API.
4. **MFA enforcement policy** — `requireMFA(ctx)` decorator on billing,
   role grants, GDPR delete. We have the storage; we need the gate.
5. **Org-scoped subdomains** — biggest UX/multi-tenancy upgrade for
   B2B SaaS. Cookie scope, branding, white-label all flow from this.
6. **Sample data extension** — optionally let products add a demo-data action
   after required organization setup.
7. **Independent incident communication** — keep `/status` as a live probe,
   then connect and exercise a status channel outside the product failure domain.
8. **Self-serve SSO admin** — paying enterprise plans should be able to
   wire SAML themselves. WorkOS Connections handle this if we expose it.
9. **Audit log streaming to customer S3 / Datadog** — compliance teams
   ask for this on day one of vendor review.
10. **Billing usage UI** — chart of usage vs plan limit, "you'll hit
    your limit on day X" projections. Big retention/expansion lever.

---

## Known security gaps

Severity: 🔴 critical · 🟠 important · 🟡 hardening

### Open

_All previously-open gaps closed 2026-04-25._

### Resolved 2026-04-26

- ✅ **GetOrgEntitlements had no authz** — any authenticated user could read any org's plan + usage. Now gated by `requireOrgMember` (platform admins implicitly satisfy via membership).
- ✅ **OverrideEntitlement had no authz** — implicit JWT-only. Now requires `platformAdmin`.
- ✅ **API key scopes enforced on more endpoints** — webhooks (Create/Delete/List/Test/GetDelivery/ReplayDelivery/RotateSecret) and api-keys (Create/List/Revoke). 5 new unit tests pin the wildcard semantics + the JWT pass-through.
- ✅ **Self-serve SSO admin (WorkOS Connections)** — proto SSOAdminService + business / handler / WorkOS HTTP client + migration 23 + /admin/sso FE. Stub-mode when the selected Codefly identity configuration has no `IDENTITY_MANAGEMENT_API_KEY`, so dev exercises the full flow.
- ✅ **Audit-export FE admin form** — was backend-only; /admin/audit-export now lets org admins configure their bucket through the UI. Pre-flight connection probe at Save time so bad creds fail fast.
- ✅ **s3 plugin now actually runs MinIO** — was a redis-template scaffold (port 6379, redis ping readiness); now real (port 9000, /minio/health/live, structured conn keys, agent v0.0.2).
- ✅ **User settings API** — JSONB-backed (`users.settings`) + UserSettingsService + /settings hub (theme / locale / timezone / date-time format / email opt-ins).
- ✅ **Theme toggle** — next-themes wired with system / light / dark, persists per user via the settings API, syncs across devices.
- ✅ **Stripe billing portal in /admin/billing** — Connect-RPC `BillingService.OpenPortal` works without the auth-gateway.
- ✅ **Stripe invoices list** — last 12 invoices on /admin/billing with hosted-detail link + PDF download.
- ✅ **Rate-limit visibility** — X-RateLimit-* exposed via CORS; FE captures every response, banner appears at <10% remaining.

### Resolved 2026-04-25

- ✅ **User identity endpoints unauthenticated** — `AddIdentity`, `FindUserByIdentity`, `ListUserIdentities` would let any authenticated caller enumerate provider identities or attach attacker-controlled identities to any user. Now gated by `requireSelfOrPlatformAdmin` / `requirePlatformAdmin`.
- ✅ **gRPC server had no in-process auth interceptor** — handlers assumed the auth-gateway ext_authz check was in front; direct port hits bypassed auth. Added `grpcAuthInterceptor` mirroring the Connect interceptor (defense in depth: api validates the bearer regardless of upstream).
- ✅ **Connect server had no CORS** — browser preflight returned 405; every Connect-Web request from the FE failed in production-style architectures. Added `rs/cors` middleware.
- ✅ **MFA is enforced and refresh-safe** — enrolled users receive no normal session until a durable one-use challenge succeeds. JWT/session evidence carries `amr`, `auth_time`, `acr`, and `mfa_at`; refresh preserves rather than renews that evidence. Refresh re-resolves verified enrollment: newly enrolled MFA terminates AAL1 refresh families and requires login, while removed MFA strips factor methods and downgrades the successor to AAL1. General sensitive operations apply the configured recent-AAL2 policy to enrolled users, and to every privileged actor whether enrolled or not — a platform role of any grade, or ownership of the request's organization — so for the principals whose compromise is the whole platform or the whole tenant, lack of enrolment is a refusal rather than a bypass. Money-moving billing checkout/portal is stricter still and always requires fresh AAL2. Passkeys require WebAuthn user verification with exact Codefly-configured RP/origin policy; complete credentials and ceremony state use Vault Transit envelopes. TOTP seeds are encrypted and recovery codes are one-use bcrypt hashes.
- ✅ **API key scopes forwarded but not enforced** — the auth-gateway ext_authz check set `X-Scopes`; handlers ignored. New `requireScope(ctx, "resource:action")` gate with wildcard support (`*`, `users:*`, `*:read`). Applied to `ListUsers`, `UpdateUser`, `DeleteUser` as a starter set; extend to other resources per business needs (JWT-authenticated callers bypass — RBAC handles them).
- ✅ **Access tokens not individually revocable** — Logout only killed the refresh chain; old access tokens stayed valid up to 15 min. New `auth.TokenRevoker` interface + `cache.NewTokenRevoker` Redis impl. `Logout(refresh, accessToken)` now calls `JWTMinter.RevokeAccess` which adds the jti to the revocation list with TTL = remaining `exp`. `VerifyAccess` consults the list. Falls back to `NoopTokenRevoker` (no Redis) → original behavior.
- ✅ **Impersonation had no time limit** — admin "view-as" sessions inherited the normal 15-min TTL. New `Config.ImpersonationTokenTTL` (default 5 min) auto-applied when minting tokens with `acting` claim set.
- ✅ **Cache invalidation on member-remove** — confirmed correct on a closer read. `CacheInvalidator.InvalidateMembership` calls `cache.Delete` against shared Redis, so all api instances see the change immediately. The 30s TTL is safety net, not staleness window.
- ✅ **OAuth `state` not validated server-side** — added `auth.OAuthStateSigner` (HMAC-SHA256, key derived from the JWT private key with a domain label, 10-min TTL). `BeginOAuth(provider, redirect_uri) → state` mints a server-signed token bound to provider + redirect URI. `Authenticate` requires and re-verifies it; mismatch returns the canonical `ErrInvalidOAuthState` without an oracle. The frontend fails closed if state cannot be minted. At ingress, frontend derives the exact callback origin from the real request and authenticates it to auth-gateway with Codefly's internal service credential; auth-gateway carries it across the gateway-token boundary. `IDENTITY_ALLOWED_REDIRECT_URIS` is only an optional fallback for intentional direct access.
- ✅ **PKCE for OAuth code flow** — FE now generates a 64-byte `code_verifier` per sign-in, computes SHA-256 `code_challenge`, and includes both in the authorize URL. `code_verifier` rides through `Authenticate` to `Exchanger.Exchange`, which forwards it as the standard `code_verifier` form parameter to the provider's token endpoint. Belt-and-suspenders alongside the existing `client_secret` flow — recommended even for confidential clients per OAuth 2.1.
- ✅ **Every refusal names its reason, in the response and the log** — handlers return `status.Error(codes.X, ...)` (gRPC); `translateGRPCError` in the Connect adapter maps the code to its Connect equivalent and carries the status's own message and details, so the wire message is the reason (`mfa_required`, "seats quota exhausted: used 5 of 5"), never grpc-go's `rpc error: code = … desc = …` rendering. An error that is not a status goes through one seam (`refusalStatus`, `pkg/adapters/refusals.go`): a known business refusal travels under its code with its own sentence — a duplicate pending invitation or an existing member as `AlreadyExists`, an insufficient platform role as `PermissionDenied`, a missing justification as `InvalidArgument`, a precondition (administrator continuity, an inactive impersonation target, no email delivery, no verified public origin to build a link from) as `FailedPrecondition`, a quota as `ResourceExhausted` — and anything else is `Internal` with a fixed sentence, its chain (a constraint name, a query, a call path) withheld from the caller. One interceptor on the Connect chain and on each gRPC server logs every refused call — procedure, code, the reason sent and, for a fault, the withheld cause; DEBUG for an unauthenticated or rate-limited call and the auth interceptor's own revocation-list outage (so an anonymous flood is no WARN stream), WARN for any other refusal by the caller, ERROR for the host's fault; the trace id stamped from the request's span; no request body. The portal's `refusalMessage` shows the host's sentence for `InvalidArgument`, `NotFound`, `AlreadyExists`, `PermissionDenied`, `FailedPrecondition`, `ResourceExhausted` and `Unauthenticated`, answers `mfa_required` with the passkey step-up, and keeps the screen's own fallback for every other code; `refusalToast` uses it.
- ✅ **Rate limiting per org / API key** — `cache.RateLimiter` (Redis-backed fixed-window) + Connect/gRPC interceptors. Key derivation: API-key id > org id > user id. Default 1000 req/min, configurable. Returns `ResourceExhausted` (gRPC 8 / HTTP 429) with `Retry-After` and `X-RateLimit-*` headers; a hit the counter cannot record (a Redis error, or no counter wired) is refused with `Unavailable` (gRPC 14 / HTTP 503) and `Retry-After`, and logged once as `rate limit counter unavailable, refusing (fail-closed)`; only a zero limit means no budget. Unit tests cover budget exhaustion, per-key isolation, and the refusal when the counter fails.
- ✅ **Cmd-K command palette** — global cmd/ctrl+K dialog at the dashboard root. Its generated navigation projection is shared with the sidebar/plugin registry and role-gated (admin / super_admin / personal); async user search uses Connect-ES (200ms debounce, super_admin only — server-gated, not just UI). E2E specs cover hotkey, role visibility, and navigation. Built on the existing cmdk + shadcn primitives (zero new deps).

---

## Roadmap

There is no roadmap in this file. What the host still owes its functional
contract — the `HOST-*` stories on its handbook page — is tracked story by story
in the repository's one plan, `docs/PLAN.md` at the repository root.

---

## Configuration cheatsheet

Environment variables consumed by the api:

| Var                            | Used for                                                    |
|--------------------------------|-------------------------------------------------------------|
| `POSTGRES_URL`                 | DB connection (codefly auto-injects)                        |
| `VAULT_ADDR`, `VAULT_TOKEN`    | Signing-key storage; falls back to ephemeral key in dev     |
| Codefly `application` configuration | Canonical product origin, `ORGANIZATION_CREATION` (`open` default, `platform_admin`, `disabled`), and optional one-time bootstrap admin email |
| Codefly `identity` configuration | Required provider adapter, browser endpoints, client credentials, token validation, and exact redirect allowlist; see `LOCAL_DOGFOODING.md` |
| `BILLING_PROVIDER`             | Explicit `disabled` (default) or `stripe` adapter. Also whether the deployment sells plans: only `stripe` enforces plan limits; `disabled` resolves every entitlement as unlimited ([USAGE_METERING.md](./USAGE_METERING.md#only-a-deployment-that-sells-plans-enforces-them)) |
| `STRIPE_API_KEY`               | Required in Stripe mode; test/live scope is operator-owned   |
| `STRIPE_WEBHOOK_SECRET`        | Required in Stripe mode; exact-body webhook verification     |
| Codefly `email` configuration  | `EMAIL_PROVIDER` (`resend`, `disabled`, or `log` — the log sink only in the `local` environment, and the default only there; outside it an unset provider refuses to boot), `EMAIL_FROM` (required for a deployed `resend`), `RESEND_API_BASE`; secrets `RESEND_API_KEY` and `RESEND_WEBHOOK_SECRET` (both required in Resend mode). Read only through the group, never the process environment |
| `ACQUISITION_MODE`             | `open_signup` (default), `invite_only`, `approval_required`, or `closed` |
| `WAITLIST_EMAIL_VERIFICATION`  | Require a time-limited verification email before waitlist approval |
| `SLACK_WEBHOOK_URL`            | Internal alerts (optional)                                  |
| `PRODUCT_ANALYTICS_MODE`       | `disabled` (default), durable `noop`, or `posthog`           |
| `POSTHOG_PROJECT_API_KEY`      | PostHog project capture key; required only in PostHog mode   |
| `POSTHOG_PERSONAL_API_KEY`     | PostHog person-deletion key; required only in PostHog mode   |
| `POSTHOG_PROJECT_ID`           | Positive PostHog project ID; required only in PostHog mode   |
| `POSTHOG_HOST`                 | Explicit HTTPS or local capture origin                       |
| `POSTHOG_API_HOST`             | Separate PostHog management/deletion origin                  |
| `ERROR_TRACKING_MODE`          | Explicit `disabled` or `sentry`; rejects partial config      |
| `SENTRY_DSN`                   | Server Sentry DSN, required in Sentry mode                   |
| `OTEL_EXPORTER_OTLP_ENDPOINT`  | The OTLP/gRPC target in the process environment: the operations intake's HTTPS OTLP/gRPC address, delivered from the environment's optional `telemetry:` declaration to every service. Unset means nothing is exported over OTLP; `https://` uses TLS, while `http://` is available for local plaintext receivers |
| `ABUSE_PROTECTION_MODE`        | Explicit `disabled` or `turnstile`                           |
| `TURNSTILE_SECRET_KEY`         | Server-only Siteverify credential                            |
| `TURNSTILE_ALLOWED_HOSTNAMES`  | Exact accepted Turnstile response hostnames                  |
| `CODEFLY__FIXTURE`             | Loads fixture YAML (e.g. `dev-admin`); FE login picker too |

The SDK's `Init` enables tracing when `OTEL_EXPORTER_OTLP_ENDPOINT` is
present, and `ShutdownTelemetry` flushes traces on service shutdown. Services
with no endpoint export nothing, including native `local` runs. Invalid exporter
configuration is logged without stopping the service. Accounts and auth-gateway
also install an OTLP metrics provider for unsampled request and Go runtime
metrics; no scrape endpoint is served.

Delivery uses OpenTelemetry process variables, not a module configuration group.
The environment's optional `telemetry:` declaration is the platform delivery
contract. [CLI #1097](https://github.com/codefly-dev/cli/pull/1097) supplies the
standard endpoint, service identity and resource variables to every service;
services that do not instrument telemetry can ignore them. The endpoint names
the HTTPS operations intake, rather than a collector deployed by this module.
`OTEL_SERVICE_NAME` selects trace identity, falling back to the SDK's
`module/service` identity.
Metrics also consume `OTEL_RESOURCE_ATTRIBUTES`. Core currently forwards only
`service.name` and `library.name` to traces, so arbitrary resource attributes
are not yet attached to trace exports.

| Build or reuse | Verified implementation | Decision |
| --- | --- | --- |
| Environment delivery (user choice, 2026-10-21) | Merged [CLI #1097](https://github.com/codefly-dev/cli/pull/1097) environment telemetry injection; operations intake owned by infrastructure | Reuse every-service standard OTEL delivery; remove the overlapping scoped in-cell carrier. Released CLI v0.1.197 includes both this delivery and the squash-merged lifecycle implementation. |
| Tracing lifecycle and identity | Released SDK v0.4.1 [Init / ShutdownTelemetry](https://github.com/codefly-dev/sdk-go/blob/v0.4.1/codefly.go#L66), using Core wool/otel | Reuse SDK lifecycle; remove per-service tracing bootstrap and its duplicate tests. |
| Endpoint declaration validation | Core [Endpoint](https://github.com/codefly-dev/core/blob/v0.18.0/resources/endpoint.go#L134) / [InterfaceEndpoint](https://github.com/codefly-dev/core/blob/v0.18.0/resources/module.go#L69) YAML decoders | Reuse the Core decoders before projecting deployment fields. |
| Metrics export and runtime instruments | OpenTelemetry OTLP metrics exporter and runtime instrumentation v0.71.0; Core/SDK provide no metrics bootstrap | Keep service wiring with the standard exporter. The services remain separate Go modules; no additional shared framework is introduced. |
| GC activity instruments | Runtime v0.71.0 default instruments omit cycle count and cumulative GC pause CPU time; deprecated pause instruments measure wall time instead | Retain existing `go.gc.cycle.count` and `go.gc.pause.cpu_time` callbacks and their export assertions. |

Frontend browser configuration. The server reads each value from its Codefly group per
request (`identity`, `legal`, `product-features`, `product-analytics`, `error-tracking`,
`abuse-protection`) and hands it to the browser — a deployed image is built once and
configured per environment, so nothing below is inlined at build time except where noted.
The keys keep their `NEXT_PUBLIC_*` names only so an existing group keeps working. The CSP
admits the analytics origin and Turnstile from the same per-request read. A restricted
render refuses a plain key named like a credential, so `NEXT_PUBLIC_SENTRY_DSN` may be
provisioned in the `error-tracking` group's secret half; it is the only secret-namespace
key the frontend hands to a browser, and it is public by design:

| Var                          | Used for                                                    |
|------------------------------|-------------------------------------------------------------|
| `NEXT_PUBLIC_ENABLE_SUBSCRIPTIONS` / `_SSO` / `_ENTITLEMENTS` | `product-features`: show the optional screens ([PRODUCT_FEATURES.md](./PRODUCT_FEATURES.md)) |
| `NEXT_PUBLIC_COLLECTION_CONTENT_RESOURCE` | `product-features`: permission resource collection content is governed by; empty means undeclared |
| `NEXT_PUBLIC_LEGAL_ENTITY_NAME` | Operator named in configured legal content                |
| `NEXT_PUBLIC_LEGAL_CONTACT_EMAIL` | Legal/privacy contact; required before Terms acceptance |
| `NEXT_PUBLIC_LEGAL_TERMS_CONTENT` | Operator-supplied Terms; required before Terms acceptance |
| `NEXT_PUBLIC_LEGAL_PRIVACY_CONTENT` | Operator-supplied Privacy Policy; required before Terms acceptance |
| `NEXT_PUBLIC_LEGAL_DEV_PLACEHOLDER` | Build-time: opt-in dev legal placeholders; defaults from the fixture boundary via `next.config.mjs`, off for real deploys |
| `NEXT_PUBLIC_PRODUCT_ANALYTICS_MODE` | Explicit `disabled` or `posthog` browser analytics mode |
| `NEXT_PUBLIC_POSTHOG_KEY`      | Public PostHog capture key in PostHog mode                    |
| `NEXT_PUBLIC_POSTHOG_HOST`   | Browser capture origin                                      |
| `NEXT_PUBLIC_ERROR_TRACKING_MODE` | Explicit `disabled` or `sentry` browser mode            |
| `NEXT_PUBLIC_SENTRY_DSN`     | Required browser DSN in Sentry mode                         |
| `NEXT_PUBLIC_SENTRY_ENVIRONMENT` | Environment tag for browser error grouping               |
| `NEXT_PUBLIC_SENTRY_RELEASE` | Build-time: correlates frontend errors with a release       |
| `NEXT_PUBLIC_SENTRY_SEND_PII` | `1` sends IPs / cookies / search params to Sentry           |
| `NEXT_PUBLIC_ABUSE_PROTECTION_MODE` | Explicit `disabled` or `turnstile` widget mode          |
| `NEXT_PUBLIC_TURNSTILE_SITE_KEY` | Public Turnstile widget key                              |

Accounts REST and Connect browser calls are relative and same-origin. The server
forwards them to `auth-gateway/rest` — the single product API path — and to
nothing else; backend origins are never published to browser code. `src/proxy.ts`
forwards the two product API namespaces onto that endpoint and server route
handlers dial it directly, both resolving it through the Codefly SDK on the
request, so a frontend composed with its `auth-gateway` dependency needs no
configuration. Nothing is baked into the build: an image carries no product API
address at all, so a server forwards to the gateway its own composition
injected — never one a build host happened to see. A frontend started outside the
module graph (the browser suite's own server) names the same gateway explicitly
with `PRODUCT_GATEWAY_INTERNAL`; a server that resolves no gateway refuses to
start, and fails any product API request closed rather than answering it from
the Next app.

`API_REST_INTERNAL` and `API_CONNECT_INTERNAL` are retired. They pointed the
server straight at Accounts, which bypassed the gateway's route allow-list, rate
limiter, and identity-header discipline. Setting either one now fails startup
with a migration error: remove it, and either compose the frontend with its
`auth-gateway` dependency or set `PRODUCT_GATEWAY_INTERNAL` to the gateway's REST
address.

---

## How to evaluate this starter against your needs

If you're picking a starter, ask:

1. Does it support our identity provider? **WorkOS / Auth0 / Google ✅; SAML via WorkOS ✅; LDAP ❌**
2. Multi-tenant from day one? **Yes — orgs/teams/roles built in.**
3. Stripe integration that won't bite us in prod? **Webhook signature + idempotency + portal + checkout ✅.** Dunning flows are basic.
4. Audit and assurance ready for external review? **The starter includes audit and impersonation controls, but privacy completion, production retention, legal review, and external assurance remain adopter responsibilities.**
5. Real tests that actually exercise auth/billing/audit? **Yes — Playwright e2e against the running stack.**
6. Easy to run locally? **One command (`codefly run service --fixture dev-admin`); no docker-compose surgery.**
7. What production work remains? Use the evidence-bound readiness view at `/docs/compliance`; it keeps unverified privacy, recovery, incident, legal, and assurance capabilities explicit.

---

*Maintained alongside the code. If you change a feature or close a gap,
update this file in the same PR.*
