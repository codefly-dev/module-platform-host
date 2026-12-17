# Typed settings

## Ownership and product override

Settings are a Platform Host capability, not a Codefly SDK capability.

- `services/accounts/code/pkg/settings` is the schema-agnostic Go runtime.
- `services/frontend/code/packages/saas-settings` is the schema-agnostic
  TypeScript runtime and public frontend/plugin package.
- `services/accounts/code/python/saas_settings` is the schema-agnostic Python
  runtime.
- `services/accounts/proto/saas/accounts/v1/user_settings.proto` is the
  concrete product schema.
- Generated Go, TypeScript, and Python protobuf files are the concrete
  application model.

A consuming product owns the concrete proto at that same module overlay
path and generates its Go and TypeScript bindings from the product's actual
settings. The generic runtimes are copied from Platform Host unchanged. They
accept generated protobuf message types and contain no import of a generated
Starter or consumer schema. Product-specific fields belong in the product proto
and its typed field catalog; they must never be added to Codefly SDK or to the
generic runtime.

Every Platform Host includes one common per-user settings contract:

- `appearance.theme`
- `regional.locale`, `regional.timezone`, `regional.date_format`, `regional.time_format`
- `email.product`, `email.marketing`, `email.security`, `email.weekly_digest`
- `notifications.in_app`, `notifications.push`, `notifications.sound`

The generated `UserSettings` protobuf is the only application model. Postgres
stores sparse ProtoJSON in `users.settings`; raw JSON is confined to the
Postgres adapter.

`notifications.in_app` and invitation delivery through `email.product`
describe implemented optional notification behavior. Optional in-app writes
enforce the recipient's setting inside a user-scoped transaction.
Account-protection in-app notices are mandatory and bypass that optional path.
`email.security` reserves the same mandatory policy for a future security-email
producer and cannot be disabled, but the Starter does not claim or expose
security-email delivery. The push and sound fields remain reserved in the
common settings schema for product overlays, but the Starter does not expose
controls for them because it has no push sender, subscription registry, service
worker, or notification sound behavior.

Notification delivery uses one category/channel policy:

| Category | Optional email setting | In-app | Mandatory |
| --- | --- | --- | --- |
| product | `email.product` | `notifications.in_app` | no |
| marketing | `email.marketing` | `notifications.in_app` | no |
| digest | `email.weekly_digest` | `notifications.in_app` | no |
| security | reserved; no Starter producer | always on | yes |
| billing | always on | always on | yes |

An unavailable preference read fails closed for optional delivery. A recipient
without a Starter account has no user preference, so an invitation email
remains deliverable; once the recipient has an account, the product email
setting is enforced.

## Presence and defaults

- An absent scalar inherits the typed field catalog default.
- A present scalar is an explicit override, including `false`, `""`, or `0`.
- `email.security` is the sole exception: reads always resolve it to `true` and
  updates that attempt to disable it are rejected.
- ProtoJSON `null` is treated as absent, not as a third scalar state.
- Clearing an override uses `UpdateUserSettingsRequest.clear_mask`.
- API reads materialize all common defaults without writing them to Postgres.

This lets a new user keep `{}` in storage while every API client receives a
complete, typed settings document.

The update semantics are deliberately presence-based:

| Stored leaf | Patch leaf | Clear path | Result |
| --- | --- | --- | --- |
| absent | absent | no | remains absent; reads resolve the catalog default |
| explicit value | absent | no | explicit value is preserved |
| any | explicit value, including `false`, `""`, or `0` | no | patch value wins |
| any | absent | yes | override is deleted; reads resolve the catalog default |
| any | present | yes | rejected as ambiguous |

Missing and present-but-empty parent messages have the same leaf semantics.
Reads never materialize either case. Writes create every missing parent, and
clears prune parents only when no sibling or unknown protobuf field remains.
Do not use truthiness, SQL scalar `COALESCE`, or JSON `null` to implement this
contract; use protobuf presence and the typed field helpers.

## Go

Use the product catalog in `pkg/usersettings.Fields`; never traverse protobuf
parents or address JSON keys directly:

```go
document := &accountsv1.UserSettings{}

theme, err := usersettings.Fields.Appearance.Theme.Get(document)
err = usersettings.Fields.Email.Product.Set(document, false)
path := usersettings.Fields.Appearance.Theme.Path()
```

`Get` returns the default without mutating `document`. `Set` creates missing
parents. `Clear` removes the field and prunes empty parents. `Lookup` preserves
the distinction between absent and explicitly present zero values.

## Frontend

Use the matching product catalog. It binds the generated `UserSettings` and
patch types once through `@codefly/saas-settings`; the reusable field behavior
does not change when the concrete proto changes:

```ts
const theme = Settings.appearance.theme.get(settings);
const patch = Settings.appearance.theme.patch(ThemePreference.DARK);
const clearPaths = [Settings.appearance.theme.path];
```

The frontend sends generated protobuf messages. It does not construct or parse
the stored JSON representation.

## Python

Use the matching product catalog built from the generated Python bindings with
`must_string` / `must_bool` / `must_enum`; never traverse protobuf parents or
address JSON keys directly:

```python
import saas_settings as settings

theme = settings.must_enum(UserSettings(), "appearance.theme", THEME_SYSTEM)
value = theme.get(document)
theme.set(document, THEME_DARK)
path = theme.path
```

`get` returns the default without mutating `document`. `set` creates missing
parents. `clear` removes the field and prunes empty parents. `lookup` preserves
the distinction between absent and explicitly present zero values.
`JSONCodec.marshal` / `unmarshal` is the only conversion boundary to the stored
sparse ProtoJSON. The runtime is copied unchanged into products, exactly like
the Go and TypeScript runtimes.

## Extending settings

Add the field to the product protobuf first, keep scalar presence explicit,
regenerate Go, TypeScript, and Python, then expose it in the product's typed
catalogs with one default. The schema-agnostic Go, TypeScript, and Python
runtimes must remain byte-for-byte reusable. Add tests for missing parents,
present-but-empty parents, every explicit zero value, repeated default
application, clear/reset pruning with siblings, ProtoJSON null/round trips,
concurrent sparse updates, and real Postgres recursive merge behavior. A
schema addition needs code generation but no new JSONB column.
