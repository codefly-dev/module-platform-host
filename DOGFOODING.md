# Dogfooding Platform Host

> A scripted walk-through of every shipped feature, organized by what
> you need wired (nothing → fixture → real Stripe → real identity).
> Tick boxes as you go; report regressions inline as commits or
> issues.

For a runnable local product with a real external identity provider, begin
with [LOCAL_DOGFOODING.md](./LOCAL_DOGFOODING.md). This checklist then
exercises capabilities inside that Codefly-managed dogfood graph.

---

## Pre-flight

Run **once** to make sure the agents and module are aligned with the
current source.

```bash
# 1. Enter the standalone starter repository
cd ~/Development/deus/codefly/module-platform-host

# 2. Boot the product ingress and its complete dependency graph
codefly run service --fixture dev-admin
```

Expected graph: `vault + store + cache → accounts →
auth-gateway → frontend` (plus marketing). Independent
services may start concurrently. If any service
hangs at "waiting for ready", check that step's `--debug` output.

The TUI shows green dots when each service is up. Wait for **frontend** to
report its public HTTP URL. Open that URL; its same-origin API proxy routes
backend traffic through auth-gateway.

---

## Tier 1 — fixture-only (no external creds needed)

These exercise everything that doesn't need Stripe / WorkOS / a real
SMTP. Every box should pass cleanly with just the dev-admin fixture.

### Login + identity

- [ ] `/auth/login` shows the four sign-in choices (Dana / Carol / Bob / Sarah).
- [ ] Click **Sarah Chen** (super_admin). Lands on `/`. "Welcome back" hero visible.
- [ ] Open the Admin panel and check the Users & access and Platform headings.
- [ ] Open `/admin` — every nav link returns 200, no 403/404.
- [ ] Logout (avatar dropdown). Lands on `/auth/login`. Browser cookie cleared.

### Theme toggle (new)

- [ ] Header has a sun/moon/monitor icon next to the bell.
- [ ] Click it — three options: Light · Dark · System. Selected gets a check.
- [ ] Pick **Dark**. Page repaints immediately. Reload — still dark.
- [ ] Pick **System**. macOS dark-mode toggle now drives the page.

### General settings (new)

- [ ] Visit `/settings`. Three cards: Appearance · Time & date · Email preferences.
- [ ] Change theme dropdown to **Light** + click "Save appearance" — toast "Settings saved".
- [ ] Reload — theme is light.
- [ ] **Open in another browser** (or incognito) → log in as Sarah → /settings reflects light. ThemeSync working cross-device.
- [ ] Set timezone to `Europe/Paris`, time format `24h` — Save. Reload — preserved.
- [ ] Toggle off Marketing email — Save. Reload — toggle stays off. Security alerts checkbox is **disabled-checked** (forced on).

### Org admin chrome

- [ ] `/admin/users` — the user directory includes Carol Davis. Check that the table sorts by column.
- [ ] `/admin/organizations` — 1+ orgs (Acme Corp).
- [ ] `/admin/organizations/settings` — change logo URL → save → toast.
- [ ] `/admin/teams` — empty or seeded team.
- [ ] `/admin/roles` — system + custom roles list.
- [ ] `/admin/sessions` — current session shown.
- [ ] `/admin/audit-log` — events from the seeding flow + your logins.

### API keys + scopes (new picker)

- [ ] `/admin/api-keys` — pick **Acme Corp** in the org-selector → empty table or seeded keys.
- [ ] Click **Create Key** — dialog opens.
- [ ] Form has Name + Environment (Live/Test) + **Scopes** section (NEW).
- [ ] Scopes radio offers: Read-only · Read & write · Webhook management · No scopes.
- [ ] Pick "Read-only", name it `dogfood-readonly`, Live, Save.
- [ ] Plaintext key shown once. **"Copy the key first"** button is disabled until you click Copy.
- [ ] Click Copy → "Done" enables → click Done. Key visible in table with `cfly_sk_…` prefix mask.
- [ ] Revoke that key — confirmation dialog → Revoke → row tagged "Revoked", sinks to bottom of list.

### Webhooks v2

- [ ] `/admin/webhooks` — pick Acme Corp.
- [ ] Click **Create Webhook** — dialog. Fill `https://example.com/dogfood` + tick **A user was provisioned by an administrator.** → Create.
- [ ] Toast "Webhook created". Copy the signing secret and select **I've saved it**. The new row appears.
- [ ] Row actions menu (⋮) → **Test**. Toast "Test delivery queued".
- [ ] Click the row — Deliveries panel opens (right rail). Check for a persisted delivery row.
- [ ] Click **Replay** in the detail pane. Toast "Replay queued". List grows by one.
- [ ] Row actions menu → **Rotate secret**. Confirm **Rotate secret** in the **Rotate signing secret?** dialog. Sarah has fresh MFA in this fixture. The browser suite also verifies that Alice, an organization admin without fresh MFA, receives a refusal and sees no new secret.
- [ ] Dialog shows the new `whsec_…`. **"I've saved it" button is disabled until you Copy.** Click Copy → enable → I've saved it → dialog closes.
- [ ] Delete the webhook. Toast.

### Audit-log export (CSV/JSON download)

- [ ] `/admin/audit-log` — pick Acme Corp, use the export control to download
      CSV and JSON; both files contain the events currently listed.
      (The former `/admin/audit-export` per-org S3/MinIO sink was removed with
      the object-storage service.)

### SSO admin — stub mode (new)

- [ ] Ensure `IDENTITY_MANAGEMENT_API_KEY` is absent from the selected
      Codefly `identity` configuration.
- [ ] `/admin/sso` — pick Acme Corp. Status = "Not configured", "Set up SSO" CTA visible.
- [ ] Click "Set up SSO". Same-tab redirect to `/admin/sso?demo=1`.
- [ ] After redirect, status = "Setup pending". "Continue setup" + "Disable SSO" buttons.
- [ ] Click **Disable SSO** → confirm → toast "SSO disabled". Status = "Disabled". "Re-enable SSO" button.
- [ ] Click "Re-enable SSO". Goes through the same flow. Status returns to "Setup pending".
- [ ] Audit log shows `saas.sso.setup.started` + `saas.sso.disabled` events.

### Billing admin — no-Stripe-key callout (new)

- [ ] Ensure STRIPE_API_KEY is **unset**.
- [ ] `/admin/billing` — pick Acme Corp.
- [ ] Plan card shows "Free" badge + "X features included" + Manage subscription button.
- [ ] Click **Manage subscription** → toast "Couldn't open portal: billing not configured". (Expected.)
- [ ] Usage card shows top-3 by % used (likely just `seats` since others are 0-used).
- [ ] Invoices card shows the friendly "Stripe not configured" callout pointing at the `STRIPE_API_KEY` codefly secret.

### Entitlements

- [ ] `/admin/entitlements` (super_admin only) — pick Acme. Free plan rows: seats, api_keys, api_calls_monthly, sso, audit_log.
- [ ] Click **Override** on `seats` → set to `999` + reason "dogfood test" → Apply. Row updates, **Override** badge appears.
- [ ] Verify `/admin/billing` usage card now shows seats out of 999.

### Rate-limit visibility (new)

- [ ] Open browser devtools Network tab on any /admin page. Refresh.
- [ ] On any RPC call, response headers include `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.
- [ ] (Hard to trigger the banner without 900+ requests in 60s — skip unless you have a load script handy. Or temporarily lower `defaultLimit` to 5 in `pkg/adapters/rate_limit_interceptor.go` and refresh a few times to see the bottom-center amber pill.)

### MFA

- [ ] `/settings/mfa` — TOTP setup dialog. Scan QR with Authenticator app, enter code → "MFA enabled".
- [ ] Logout, log back in → access granted (cookie still trusted from this device for now).
- [ ] Try a sensitive op that requires MFA (e.g. webhook RotateSecret) — should now succeed because mfa_satisfied=true on the JWT.

### GDPR + consent

- [ ] `/settings/data` — export request → kicks off export. Should land in a downloadable URL (or queue notification).
- [ ] Visit any page in incognito (logged out) → ConsentBanner appears bottom-right. Click Accept → banner gone, localStorage key set.
- [ ] Log in (any user) → after a moment ConsentBanner reappears (because terms version on server > stored). Click Accept → server records acceptance. Reload → banner stays gone. Audit log has `consent.accepted`.

### Status page

- [ ] `/status` (publicly reachable, no auth) — JSON probe table: postgres, redis, vault green dots. Latency in ms.

### Command palette

- [ ] Cmd+K (or Ctrl+K) opens the palette.
- [ ] Type `web` → "Webhooks" appears, click → routes to /admin/webhooks.
- [ ] Type a fixture user email → matches via super_admin search.
- [ ] Esc closes.

---

## Tier 2 — Stripe test mode

Configure the generic Codefly `billing` capability through the
[`codefly-dev/provider-stripe`](https://github.com/codefly-dev/provider-stripe)
plugin, which refuses live keys, validates the account, observes the webhook
and projects the `billing` group. For local webhook delivery, forward to the
product ingress:

```bash
# Terminal A: keep this running; hand its signing secret to the plugin.
stripe listen --forward-to \
  "$(codefly endpoint frontend --type http)/v1/billing/webhook"

# Terminal B: run the stack once the billing group is configured.
codefly run service --env local-dogfood --fixture dev-admin
```

Use the signing secret printed by the same Stripe CLI listener. A remotely
registered webhook needs the ingress exposed through public HTTPS.

- [ ] `/admin/billing` — Plan card shows **Pro** badge.
- [ ] Click **Manage subscription** — redirects to Stripe-hosted billing portal.
- [ ] Update card / cancel subscription → return → status reflects.
- [ ] **Invoices card** — shows the test invoice. Click invoice number → opens hosted detail. Click PDF icon → downloads.

---

## Tier 3 — real WorkOS identity and SSO management

Configure WorkOS exclusively through the `local-dogfood` Codefly profile:

```bash
codefly doctor workspace --env local-dogfood
codefly run service --env local-dogfood
```

See [LOCAL_DOGFOODING.md](./LOCAL_DOGFOODING.md) for the generic public and
secret identity manifests. `IDENTITY_MANAGEMENT_API_KEY` enables the WorkOS
Admin Portal integration; `IDENTITY_CLIENT_ID` and
`IDENTITY_CLIENT_SECRET` enable actual hosted login.

- [ ] `/admin/sso` — pick Acme Corp. Click "Set up SSO".
- [ ] Browser redirects to `https://api.workos.com/portal/...` admin portal.
- [ ] Configure a connection (SAML or OIDC) using your test IdP.
- [ ] After the portal flow, redirect back to `/admin/sso`. Status = "Active". connection_id populated.
- [ ] (Optional, big spend) Configure your IdP to allow a test user with email matching Acme's domain. Log out, attempt login with that email — auth-gateway should route to WorkOS via the connection_id.

---

## Tier 4 — full provider telemetry and abuse stack

Configure the remaining adapters as Codefly configuration groups, then start
the same Codefly-managed graph. For each of `email` (Resend),
`product-analytics` (PostHog), `error-tracking` (Sentry) and
`abuse-protection` (Turnstile), copy
`configurations/local-dogfood/<group>.env.example` and
`<group>.secret.env.example` to their Git-ignored names and fill them in
([LOCAL_DOGFOODING.md](./LOCAL_DOGFOODING.md#configure-providers-through-codefly)).
Operational telemetry has no configuration group. Use the environment's optional
`telemetry:` block with the HTTPS operations intake.
[CLI #1097](https://github.com/codefly-dev/cli/pull/1097) delivers the standard
endpoint, service identity and resource variables to every service.
With no endpoint, no traces or metrics are exported, including native local runs.
Turnstile's published test keys drive the three abuse-protection cases:

| Case | `NEXT_PUBLIC_TURNSTILE_SITE_KEY` | `TURNSTILE_SECRET_KEY` |
| --- | --- | --- |
| pass | `1x00000000000000000000AA` | `1x0000000000000000000000000000000AA` |
| fail | `2x00000000000000000000AB` | `2x0000000000000000000000000000000AA` |
| replay | `1x00000000000000000000AA` | `3x0000000000000000000000000000000AA` |

```bash
codefly doctor workspace --env local-dogfood
codefly run service --env local-dogfood
```

- [ ] Create and resend an invitation. Resend shows one provider message and the admin invitation changes `queued → sent → delivered`.
- [ ] Replay a Resend webhook. The API returns `200`, but the `svix-id` ledger contains only one event and state does not regress.
- [ ] Tamper with a forwarded Resend payload or use an old timestamp. The receiver returns `400` and writes nothing.
- [ ] Grant analytics consent, navigate through onboarding, and verify bounded browser plus durable backend events in PostHog.
- [ ] Withdraw analytics consent or log out. Browser capture stops immediately and identity resets.
- [ ] Trigger controlled browser and backend errors. Sentry correlates release and environment without creating performance transactions.
- [ ] With `OTEL_EXPORTER_OTLP_ENDPOINT` unset, exercise login/onboarding and observe stdout logs. With a reachable collector configured, confirm trace and metric delivery. An invalid exporter setting must be logged without preventing the service from starting.
- [ ] Switch Turnstile to the **fail** keys. Registration and waitlist submission fail without database writes.
- [ ] Switch Turnstile to the **replay** keys. The first deterministic verification follows Cloudflare's fixture behavior; replay rejection leaves state unchanged.

---

## Test status

| Surface | Test layer | Where |
|---|---|---|
| Backend (Go) | unit + integration | `module/services/accounts/code/**/*_test.go` (200+ files) |
| FE (Vitest) | unit | `module/services/frontend/code/src/**/*.test.ts(x)` (100+ files) |
| FE (Playwright) | e2e | `module/services/frontend/code/tests/e2e/*.spec.ts` (login, navigation, admin-flow, auth-boundary, command-palette, revocation, webhooks, sso-admin, security-headers, admin-routes-smoke, acquisition-journey, consent) |

Counts drift fast; trust the trees above over any snapshot table.

Run them:

```bash
# Backend — Codefly asks the service agent to run the Go suites.
cd module/services/accounts
codefly test service

# FE unit — Codefly asks the service agent to run Vitest.
cd ../frontend
codefly test service

# FE e2e (heavy — Codefly owns the dependency graph)
codefly test service --suite e2e --fixture dev-admin -- --trace=off --retries=0
```

---

## Known gaps you'll hit during dogfood

- **API key auth direct-to-api in dev**: scope enforcement is wired
  on the handlers but the Connect interceptor in dev-mode (no auth
  sidecar) doesn't validate `cfly_sk_*` keys. Dogfood with JWT auth.
- **Email-send flows**: magic links / verification emails / transactional
  notifications log only in dev. Real Resend integration is wired but
  not exercised in fixture mode.
- **Per-org subdomains**: not yet wired. Acme is reached at the same
  origin as everyone else.
- **i18n**: locale picker stores the preference, but UI text is
  English-only — no translation files yet.
- **API-key Revoke gating**: still requires platform_admin per a
  TODO in `pkg/adapters/rpcs.go`. Org admins can't revoke their org's
  own keys today; they can create them. Fix is in the backlog.

If anything in Tier 1 is broken, **stop and report** — that's the
fixture-only happy path that should never need creds.
