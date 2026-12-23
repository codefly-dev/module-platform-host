# AGENTS.md — auth-gateway

The single front door. Every request a consumer makes arrives here, gets an
ext_authz Check, and is proxied to a service — or to a declared solution
upstream from the durable registry. Read
[../../GATEWAY_ROUTES.md](../../GATEWAY_ROUTES.md) for the generated route
inventory and [../../SOLUTION_REGISTRATION.md](../../SOLUTION_REGISTRATION.md)
for the trust model behind declared presence.

Nothing here may name a specific solution or composed module: every seam is
generic, and a registered target is data, never a branch.

## What a deployed gateway refuses to start without

Three of this service's controls are only controls when the thing they depend on
is there, and each used to degrade into something that read as working:

- **A trusted-proxy range** (`gateway/TRUSTED_PROXY_CIDRS`). SP-GW-09 requires the
  anonymous and authentication-factor budgets to key on the originating client.
  Empty means no forwarding header is trusted, so `clientIP` answers the peer —
  behind the frontend, the frontend's own pod — and every caller shares one bucket.
  It read as working: the limiter was enabled and the buckets were enforced.
- **A shared rate-limit store.** Per-replica counters enforce the configured budget
  times the replica count, and which replica a caller lands on decides their share.
- **A revocation store.** A revoker with no store answers "not revoked" to every
  question, so a signed-out session, a killed device and an ended impersonation
  window all keep authenticating until their tokens expire — and no request can
  tell that from an empty revocation set.

Each refuses at boot outside local development, naming what to provision. Local
development keeps all three fallbacks: one replica, no ingress hop, no cache
service, and the alternative is a gateway that cannot start.

## Whose budget a request spends

The general budget is a caller's, not an organization's: a signed-in person has
their own within their organization (`gateway/RATE_LIMIT_PER_PERSON_PER_MINUTE`,
1,000 when unset), and everyone in an organization also counts under its ceiling
(`gateway/RATE_LIMIT_PER_ORGANIZATION_PER_MINUTE`, 20,000 when unset), each with
a 20% burst. A request the person's budget refuses is not counted against the
ceiling. A caller with no organization is counted by client address, and the
webhook and authentication-factor budgets are their own, as before. The refusal's
log line names the limit that was hit: `key=… (person)` or `key=… (org)`.

The limiter reads who is asking from `X-Org-Id` and `X-User-Id`, and those are
this gateway's: every path that reaches the limiter strips them from the caller's
request and stamps them from the check of the verified credential. A new path to
the limiter must do the same before it, or its callers choose their own bucket.

## Reading declared solution upstreams

An installation delivery may race withdrawal or an unavailable registry. Failed
route resolution carries no routing entry: return a retryable 503 before reading
its fields, including in logs. A replacement binding must also fail the claim's
target/binding comparison. The installation consumer stays alive in both cases.

`GET /solutions/_registry` returns this replica's read projection: identity,
publisher, revision, declared target and kind, status (`active`, `pending`,
`tombstoned`) and, for either kind with a frontend block, the manifest the frontend renders
its page from — built here (`solutionManifest`) from the `frontend` block of
the applied presence, which accounts copies onto the record's frontend half,
plus the host's own constants: the asset path, the backend alias, the
capability path. A record whose applied manifest this gateway dropped carries
`refusal`: the applied generation and the class — rejected by the parser, or
naming another binding, generation or alias. The full reason goes to the log
once at WARN, and again only when it changes. A later readable generation clears
it. It exposes no address: where a solution's backend is reached is resolved in
this process and stays here, which is why `refusal` never carries the parser's
text. The frontend reads it with the cluster-internal credential.

The route snapshot also carries `authority.principal` from that exact applied
manifest, beside its endpoints and registration. An alias is not a principal:
absent authority stays empty, and mismatched or removed generations supply no
principal. This projection chooses no runtime path or caller credential.

The gateway proxies `/solutions/{id}/…` using the same verified identity and
header discipline as catalog routes, with per-viewer installation admission.
Only public `/assets` and `/.well-known` paths accept unauthenticated GET/HEAD.
A declared module with a frontend block uses that same public asset surface.
A module's data requests go through the hop (below), never through
`/solutions/<alias>/*`, which never turns into a second module API surface. A headless
current generation can retain previously admitted versioned assets while its
target remains live; its own version opens no mutable asset path. Withdrawal and the registry lease apply to
both kinds, including public assets.

## Module calls go through the hop

Every module admits only a call the hop admitted: a single-use admission signed
over the method, the module's audience, the Work Context's digest, a nonce and a
30-second window, verified against the admission keys the host publishes in
`Keys`. A local run composes the authority module, whose edge is the browser's
origin and whose hop signs. A cell composes no authority module, so this gateway
**is the hop** there (`gateway_hop.go`), built from the same library the
authority's hop service is (`codefly-dev/authority` `libraries/hop`). Nothing
reaches a module directly from this gateway.

When a hop is configured, `/ready` also requires that same forwarding front's
`Ready()` publication lease, in addition to upstreams and verification keys.
Initial registration refusal, lease expiry, cancellation or close makes it
unready; successful renewal can restore it. No configured hop leaves ordinary
readiness unchanged, and `/health` remains process liveness. Publication alone
does not prove downstream verifier propagation or preserve a signer across
instance reloads; the owner's prepublication overlap requirement still applies.

- **Its faces**, both on the `hop` endpoint (gRPC over HTTP/2 to the gRPC face,
  everything else to the HTTP/Connect face), serve a composed workload calling a
  module with a Work Context addressed to it (a module calling another, a
  solution's runnable binding). The library asks the authority's `Check`
  whether the method may run for that context, signs the admission and forwards
  to the exact listener `hop-routes` names.
- **A browser's module call** on this gateway's own listener, once the catalog
  found no route: the person is authenticated as on every protected route
  (ext_authz, revocation included), the call is metered on the organization's
  budget, the authority's `Issue` gives the person's Work Context at the module
  whose published routes resolve the path on each request, and the call goes through the same HTTP face in-process with that
  context and nothing else: no `Authorization`, no `Cookie`, no identity header,
  no caller `x-codefly-*` header. A path published by two modules is refused
  (409); a module route under a `/v1/` prefix the catalog owns is refused (403).
  Whether the person may use the module is the authority's answer (`Issue`, then
  `Check`), never this gateway's. Browser authentication and Issue refusals use
  Connect's error writer
  for protocol callers, preserving the authority's code and reason; ordinary
  HTTP callers keep the HTTP error response. An expired bearer returns
  Connect `Unauthenticated` (HTTP 401), allowing the host to refresh the
  session and retry once. An authenticated permission denial returns 403.

The frontend's separate module binding reaches `/_browser/<Connect procedure>`.
This dispatch is terminal: POST with a canonical package/service/method path only,
no encoded path components, host namespaces or catalog-owned procedures. It
invokes the existing browser admission above and returns a refusal when no hop
or publication exists; it never falls through to internal exchanges, registry
reads or solution handlers. The marker conveys no authority. The frontend
retains it upstream and refuses noncanonical components before URL construction,
so fetch normalization cannot remove it while carrying internal trust headers.

**What the front door refuses itself is recorded.** The hop keeps no record:
each refusal was a line of this gateway's log. `gateway_hop_refusals.go` hands
the front door a sink (`forward.Config.Refused`) that sends every refusal the
hop made itself to accounts' audit journal
(`WorkContextService/RecordHopRefusal`, the internal tier, with the
cluster-internal credential): no Work Context, a module this hop does not stand
in front of, no published route, an authority that did not answer in time, an
unsignable admission, no admission-key publication, a module that did not
answer. A refusal the authority made and the hop passed on is not sent, because
the authority told its own host. Recording is bounded (two seconds) and best
effort: the refusal stands and the caller is answered whether or not accounts
took the row, and a row it did not take is a log line. The request message is
accounts' `hop_refusals.proto`, vendored byte for byte.

The composition names the modules in `hop/MODULES`; Codefly generates
`hop-routes` from their published API catalogs. Each instance generates its own
admission key at boot (the host pins one key per hop instance, so replicas
sharing a delivered seed would refuse each other) and registers its public half
with accounts' `RegisterAdmissionKey` under its workload credential
(`module-identity: true`), renewing it while it runs. accounts admits this
service account in the host's own namespace as a hop, beside the composed
authority hop (`GatewayHopService`, pinned to this manifest by a test). A run
that states no `hop/MODULES` for this gateway — a local run, where the authority
hop signs — stands no hop here and registers no key, and a module path is an
unexposed one (404).

The registry's `SolutionDeclaredBinding.kind` positively identifies each surface.
An unspecified kind is refused by both. Neither presence nor a reusable alias
constitutes organization consent.

Module identity exchanges are described below; accounts owns their authority.

The gateway reads no owner (core's `Inspected` carries none), so it cannot tell
a module operation context from a person's capability by anything it holds: a
source-operation context, an installation task and an installed binding's child
are each a person's and each sealed to an installation that is not the target's.
That is why the arm asks the issuer rather than reading the seal. Accounts
admits exactly one shape, and two tests in accounts
(`pkg/adapters/workload_operation_admission_test.go`) hold it there:
`TestEveryMintHasAWorkloadOperationVerdict` asserts the verdict for every mint
RPC, binding mode and signing entrypoint, with only `StartModuleOperationTask`
admitted, and `TestWorkloadOperationTableNamesEveryMintAndOwnerKind` fails when a
mint RPC, a signing entrypoint or an owner kind appears that the table does not
name. On this side, `TestModuleRoute_TheBearerLessArmAdmitsOnlyWhatTheIssuerAdmits`
pins every refusal to 401 before anything else is read.

## Solution apps in a disposable native run

The open proposal is a local experiment. Only `CODEFLY_HOST_SOLUTION_APPS=1`
opts in. The gateway refuses this setting outside native local development.
Use a compatible Accounts build with the same setting and a configured hop.
Keep every serving instance compatible for the lifetime of a protected
installation. The setting controls app operations. Even with it off, the
gateway authenticates inspection and requires Accounts to mark an ordinary
page. A missing workload proof, an older Accounts without this check or
a missing decision blocks legacy access. Disabled Accounts also refuses
startup on a store with protected installations. Suspend access or dispose
of the installation before rollback. There is no production rollout or
fleet negotiation.

The frontend checks the browser origin. Its same-origin `/api/solution-apps`
handler sends a JSON POST to `/_solution-apps` with the internal token and
person's bearer. The gateway checks both, applies the ordinary person and
organization budgets, and posts the selection to Accounts at the resolved
private REST route `/internal/solution-apps`. Only the bearer and gateway's
workload proof in `X-Codefly-App-Actor` travel with that JSON. Accounts owns
live identity, signed projection eligibility, manager and team grants,
revision checks, audit and single-use tickets. Only a manager may activate,
grant, revoke or resume. App admins can suspend. Reading needs a user grant.

`run` requires the private `team-grants/v1` answer. The gateway compares its
selection with the request and signed `solution-app:v1` task, verifies the
session, tenant, installation, binding and scopes, and resolves a single
published Connect Get or List. It builds either an empty object or the
authenticated organization input. The existing hop checks the method with
Authority and signs the admission. The browser receives only the successful
JSON object. Requests are limited to 16 KiB and replies to 1 MiB. Streaming,
redirects, credentials, routing details and URLs are refused. The result
checks cannot sandbox a hostile module or same-origin remote.

Public bundles and discovery use the anonymous surface with no credentials,
even when another tenant protects the same solution. Their IP budget applies.
For a named browser page, solution backend, MCP and its
resource-confined mint, only a fresh `check-legacy` answer with
`protected: false` permits the old path. Accounts may apply the veto across
tenants when a credential cannot establish one. Calls without a page,
workload exchanges and the separate hop listener still require issuer-side
enforcement. A legacy check is a separate request and cannot serialize
activation with work already admitted. The gateway tests use a private
Accounts double and a real signed hop. They do not qualify the composed host,
persistence, live policy changes or mixed versions.

## What a runtime-registered upstream receives, and what it does not

A solution receives a credential addressed to it alone, and never the
credential the caller presented: no `Authorization` bearer, no `Cookie`, no
`Proxy-Authorization`. A catalog route is untouched: accounts is the host's own
API, where the session IS the credential. (A composed module is not proxied
from here at all; every module call goes through the hop.)

**Every caller credential stops at this gateway (SP-GW-07, closed on this
side).** The host access token carries one host-wide audience and the person's
full authority, an API key lasts as long as the key, and a token bound to the
solution's own resource is still admitted at the delegation mint: a solution
holding any of them could act with it somewhere else. So
`forwardUpstreamCredential` (`gateway_solutions.go`) removes it from every
authenticated request it forwards and puts in its place, under the Work
Context header, **a Work Context at that solution**: the authority's `Issue`,
addressed to the principal the solution's applied manifest declares, short
lived and issued on each request through the same path the browser uses
for a module (`personContexts`). It is refused everywhere else: this
edge refuses it at another solution's route by its audience, and it is no
access token at the host's API
(`TestWhatASolutionReceivesIsRefusedAtTheHostAPIAndAtAnotherSolution` replays
everything a solution received at both).

It is one mint for every credential. Each is presented to the authority as
itself (the bearer), and the authority verifies it and decides. The gateway
states nothing about who the caller is:

- **A person's session.** The Work Context carries what the person holds at
  the solution through their role on its installation.
- **An API key.** The authority issued the key and validates it. The Work
  Context carries the key's scopes within what its owner holds at the solution,
  and a key whose scopes hold nothing there is refused. The key never reaches
  the solution.
- **A resource-bound token.** The authority reads the resource from the
  token's own signed audience and issues only at the solution that resource
  names. Beside the token the gateway attests one thing under the gateway
  credential (`attestedAdmission`): the installation its entitlement check
  admitted the request under, which no credential carries.

What travels in each case:

| The request carries | The solution receives |
|---|---|
| a person's session, and the solution's delivery declares an authority principal | the person's Work Context addressed to that principal; no bearer |
| an API key, and the delivery declares a principal | a Work Context addressed to that principal, carrying the key's scopes within what its owner holds there; never the key |
| a resource-bound token on the routes of the solution its resource names, and the delivery declares a principal | the person's Work Context addressed to that principal; never the token |
| any of the three, and the delivery declares no principal | the stamped identity and no credential (there is no audience to address one to); accounts reports the installation as not ready for it |
| the caller's own Work Context, which this edge held to the route's audience | that Work Context; no bearer, and nothing minted over it |
| an impersonated session, or anything else the authority issues nothing for | nothing: the request is refused by the authority's reason |

**The authority's refusal is the request's.** A person who holds no role on the
solution's installation is refused (403, the authority's reason) even though
the entitlement check admitted them; so is an impersonated session, which is
issued nothing for the person it views as; a session that is no longer open is
401; an authority that gave no answer is 503 with no transport detail. A
gateway that cannot mint, or holds no gateway credential to attest a
resource-bound token's installation under, refuses (503). The caller's credential is never the fallback.

**The cookie never travels, whatever else does.** Nothing upstream can
authenticate with it (this perimeter refuses a cookie AS a credential by name,
see `ExtAuthz.Check`) and it carries the refresh credential's value.

**It does not travel on the anonymous module-federation surface** either, which
runs no ext_authz at all: a bearer arriving there was never authenticated for
that upstream, and the loader fetches those bytes without a person.

A solution also receives the identity `ext_authz` stamped: the subject, the
tenant, the session, the credential kind and the scope ceiling. That names the
caller; it is not a credential, and this gateway strips every one of those
names from a caller before it stamps them.

**A consumer written against the old behaviour DOES have to change.** A
solution runtime that authenticated the request by the forwarded bearer (a
session, or the resource-bound token on its MCP endpoint), or called the host
back with it, now receives none: it verifies the Work Context it is handed
(issuer, signature under the host's published keys, its own principal as the
audience, the window) and calls a module with a child of it through the
authority's `Issue`, never with the caller's credential.

## Two places for a resource-confined credential

A token issued for a solution's MCP endpoint (RFC 8707 resource indicator) is held
by a third-party client. This perimeter admits it at:

- that solution's own routes, where the resource and the path agree, and where
  it is exchanged for the person's Work Context at the solution before anything
  is forwarded; and
- `/saas.accounts.v1.WorkContextService/StartTask`, the delegation mint.

The second was added for a runtime's MCP viewer path, which minted a
viewer-owned Work Context for the module its solution consumes, carrying the
person's bearer the gateway used to forward. No solution receives that bearer
any more, so a runtime derives from the Work Context it is handed instead; the
route stays admitted, bounded on the accounts side, for a holder of the token
itself until no runtime built against the forwarded bearer remains.

**The edge check is core's `Inspector`** (`work_context.go`): encoding, issuer,
the signature under the key the capability names, window, shape, and the audience
of the route this hop resolved. It reads no live state and consumes nothing; the
callee verifies at full strength. A catalog route resolves no audience of its own,
so there the audience is left to the callee — exactly the strength that route had
before — and the code says so rather than hiding it behind an empty sentinel.

Work Context verification keys come from the configured Authority `Keys` RPC.
The gateway uses the issuer, key ID and signature algorithm published there.
During rotation it accepts the Work Context keys the authority retains. Its
separate access-token verifier continues to read Accounts' HTTP JWKS.
An access-token verification key alone confers no Work Context signing authority.

**The ceiling itself is accounts', not this gateway's.** `ext_authz` stamps
`x-codefly-resource`; the gateway resolves the solution that resource names, requires
the organization to have installed it and the viewer to hold a grant reaching it —
the same question, through the same authority, as every proxied request to that
solution — and states WHICH installation admitted the request as
`x-codefly-installation-id`. Accounts then refuses a mint for another organization,
for an audience the consumer does not declare it consumes, or for scopes outside
what it declares there. An authority that cannot be asked answers 503; a capability
is not issued on an unanswered question.

**The ceiling is the consumer's delivered authority, not a list an administrator
keeps.** Accounts reads the registry grant of the principal the stated installation
records (`business.ConsumerInvokeCeiling`): the invoke half of its operation
audiences, derived from the consumer's applied module manifest and the envelope, and intersected with the installation's consent. The
audience must be one of those bindings' audiences, and the scopes must fit one binding
there. The installation's `allowed_audiences` and `allowed_scopes` then narrow when
they name something and add no bound when empty: they are never a source of
authority, so lists that are empty or wider than the grant admit nothing it does not.

**What reaches that grant today.** The renderer derives a manifest's `authority` from a
module's `module.contract.codefly.yaml`, and from nothing else. A binding there may
declare `invoke` alone — lookup is optional, and an invoke-only binding is kept — so a
module that publishes a contract reaches this ceiling. **A solution's `api.consumes`
in `solution.codefly.yaml` does not:** it feeds the generated SDK and
`CODEFLY__API_CONSUMES`, never a manifest's `authority`. A solution with no contract has
no registry grant, so every confined mint addressed through it is refused. Rendering a
solution's declared consumption into its manifest's `authority` is the delivery half of
issue #1083 and belongs to the renderer.

What a refusal says, and who acts on it:

- **Not consented.** Consent is fixed when an organization installs (the full grant at
  that moment). A module the consumer declares afterwards, or one an administrator
  narrowed away, is refused as not consented by this installation; installing the
  consumer again consents to what it declares now. Consent cannot be widened in place.
- **Not declared**, or scopes outside what is declared at that audience: the
  consumer's delivery has to declare it.
- **The consumer's own audience** (its prefix, or `solution:<its binding>`): refused,
  because the credential already reaches that consumer's own routes. It is refused
  before any binding is read: a self-admitting binding (headless or delegation work)
  may name its own module, and it must never admit a person's credential held by a
  third party.
- **Capabilities withdrawn** by the installation's consent: refused as such, not as an
  inactive installation; installing again restores them.
- **An installation that records no delivered authority** (made before installations
  recorded it) declares nothing. This gateway's entitlement check already leaves such
  an installation out, so the caller sees the generic 403 above before any mint; the
  named refusal in accounts is the second line, not what an operator will read.

The decision holds until the capability leaves: StartTask opens the authority use
span before any other transaction, so an uninstall or narrowed consent waits for the
mint. The span does not hold the in-memory registry a redelivery replaces, so the
consumer's declaration is re-checked after signing and a changed one refuses the
capability (`Aborted`, ask again). A withdrawal published after that check lands after
issuance, bounded by the capability's lifetime like every other one.

Both stamps are on `untrustedAuthHeaders`, so a caller can assert neither and cannot
pick its own ceiling. The consumer check and the installation stamp run on the HTTP
gateway path, where the registry and the entitlement authority live; a deployment
driving `ext_authz` from Envoy gets the route confinement and the carried resource
but not the consumer check — the same asymmetry the gateway credential already
has, and in the same direction.

`x-codefly-installation-id` is also what a solution's runtime reads to name an
installation on every mint it makes. It will not take one out of a capability a
caller carried — inbound, that carrier is caller-controlled — so the hop that
resolved the consent is the only party that can supply it.

## A registered client calls without a proxy

The host's own frontend reaches this gateway through a server-side proxy, so it
never needed cross-origin access and the gateway answered none: no `OPTIONS`, no
`access-control-allow-origin`. That made the proxy the only door. A second
client — an add-in, a CLI, a customer portal — could only get in by holding the
same shared secret, which is the arrangement the boundary rules forbid.

What opens the door is an identity, not a relaxation. accounts mints a client's
access token with `azp` naming its registration, the ext_authz check projects
that as `x-client-id` (stripped from caller input like every other canonical
identity header), and `ClientRegistryService/ListRegisteredClients` says which
exact browser origins that client declared. `code/gateway_clients.go` caches the
answer the way `gateway_solution_registry.go` caches the solution registry, and
`code/gateway_cors.go` decides from it:

- A **preflight** from a registered origin is answered before routing, from the
  origin alone — a preflight carries no credential, so approving one authorizes
  nothing. An origin the registry does not know falls through to the router and
  is refused, exactly as before. It never promises what the request path would
  withhold: a solution's public sub-paths run with identity stripped and no
  ext_authz check, so a bearer there names no client, and a preflight that
  intends to send one is refused rather than answered.
- The **request** is bound in `proxyTo`, the one point every forwarded request
  passes through whatever route matched it: a token naming a client must arrive
  from an origin that client registered, or it is refused before it reaches any
  upstream. A token issued to one client is therefore useless from another's
  page, on catalog and solution routes alike.
- `X-Codefly-Public-Origin` — the WebAuthn relying party, the origin an OAuth
  start is validated against — is NOT derived from that registration, and was.
  A registered client's own origin was stamped as the verified public origin,
  which made the host's relying party and its sign-in redirect target a value a
  client chose by registering it; accounts' readers all compare the forwarded
  origin against the configured one, so the two authorities disagreed and the
  weaker one was the one that named the client. The configured origin is the
  authority, and the frontend's internal-token path is what establishes it.
  A registered client therefore does NOT get a verified origin of its own: a
  WebAuthn ceremony and a `BeginOAuth` redirect for such a client resolve against
  the configured origin or the static allowlist, which is also the only reading
  compatible with one relying-party id per deployment. Cross-origin access for
  the client is unaffected — that is the CORS decision above, from the same
  registration.

**The grant on a forwarded response is this gateway's, and only this gateway's.**
Every proxied response has its `access-control-*` headers stripped before the
gateway stamps whatever it granted — including when it granted nothing. An
upstream may answer CORS itself, and accounts does: its generated handler hands an
empty allowlist to a library that reads empty as allow-all, so it answers a
wildcard origin with credentials true. Forwarded verbatim, that made the public
surface grant a cross-origin read the gateway had granted nobody, and made an
empty allowlist grant everything. The generated handler is the `go-grpc` agent's
to fix; what the gateway owns is that nothing leaves it claiming a grant it did not
make.

Two deliberate limits. **Credentials are never allowed**: a registered client
authenticates with its bearer, and echoing `access-control-allow-credentials`
would additionally let a cross-origin page ride the host's session cookie.
And a request presenting a credential that names **no** client — the host's own
web session, an API key — is untouched by all of this. It takes the same path
with the same headers as before the registry existed, which matters because the
frontend's proxy copies the browser's `Origin` header through verbatim, so a
host page's own same-site write arrives here carrying an origin the registry has
never heard of. A cookie is treated as such a credential: a cross-origin page
cannot attach one, so a request bearing one came through that proxy.

A request carrying **no** credential at all is the one case judged on its origin
alone, because obtaining the first token is itself a cross-origin call made
before there is any `azp` to bind to. Judging it on the bearer would leave a
registered client able to sign in and never able to read the token it signed in
for — the exchange would be served, the code spent, and the browser would
discard the response.

Consequently the solution **public** surface (`/assets`, `/.well-known`) is
granted on its origin alone, like any other uncredentialed read — a module
loader pulling a remote's chunks is exactly that. What it cannot do is carry a
bearer: identity is stripped there and no ext_authz check runs, so the gateway
has nothing to bind, and both halves say no rather than one promising what the
other drops.

## The workload endpoint

`workload` (`api: http`) serves the gateway's full handler over plain HTTP on a
port of its own, which Codefly allocates like the other two; a gateway that
cannot resolve it does not start. The production listener requires the protected
waypoint's exact `By=<waypoint>;URI=<presenter>` XFCC assertion, with a single
canonical value. Missing, duplicate and malformed assertions are refused before
the handler. `gateway/WORKLOAD_PRESENTER_PRINCIPAL` supplies the expected waypoint
identity and is required outside native development. This header is trustworthy
only with protected enrollment, HTTP sanitization, and destination policy that
admits the waypoint alone; comparing `By` does not establish that network fact.

The three module credential exchanges (`/modules/_work-context`,
`/modules/_operation-context`, `/modules/_source-operation-context`) are served
on this endpoint and nowhere else: on `rest` they are unexposed paths (`404`).
The listener puts the authenticated presenter in private request context and
removes the raw headers. `moduleMintContext` sends that principal to accounts
with the existing gateway-provenance credential, separately from the internal
perimeter credential. A caller's presenter header is never copied into the RPC.
Accounts verifies provenance and compares the presenter's namespace and
ServiceAccount with TokenReview before granting work authority.

Native development has no waypoint and stamps no presenter. Accounts permits
that absence only with its actual non-pod stand-in Kubernetes client; a local
flag on the gateway cannot disable the production Accounts check. These are
source-level controls; the composed mesh path still requires traffic qualification.

Solutions are proxied over plain HTTP to the address the Codefly SDK resolved,
through the same guarded transport as a module (`registeredTransport`); the
install step goes the same way. No SVID is served, presented or verified
anywhere.

## Brokering a module's Work Context

`POST /modules/_work-context`, on the workload endpoint, takes the module
pod's **projected ServiceAccount token** as `Authorization: Bearer <token>`
(exactly one header, that scheme), body `{prefix, organization_id?, queue?}`, bounded
at 4 KiB. Nothing is reported with it: a solution's address is resolved and its
manifest comes from its presence
([SOLUTION_REGISTRATION.md](../../SOLUTION_REGISTRATION.md#7-declared-presence-one-signed-module-manifest-per-binding)).
Accounts answers `FailedPrecondition`
for a workload that is admitted and installed nowhere, relayed as `412`. A shared module may select a known organization or ask Accounts to assign
one from work on its registered queue. A queue request cannot include an
organization. An idle queue returns 204; an assignment returns the confirmed
queue and a capability for a single tenant. Accounts checks the live installation
and queue consent. A
tenant-pinned module may omit the selector or name only its pinned tenant.
No secret header is read: `X-Codefly-Module-Secret` is deleted with
the secret (#1056) and only stays on the strip list. The gateway forwards the
token unread to accounts (`ModuleCapabilitiesService/MintModuleWorkContext`,
`EXPOSURE_INTERNAL`), which reviews it, binds it to the pod's running build
(`BindExecution`) and owns every rule about what the resulting capability may
do — see
[../accounts/AGENTS.md](../accounts/AGENTS.md). The gateway mints nothing itself
and adds no authority of its own.

`POST /modules/_operation-context` is its headless sibling, on the same
perimeter: the cluster-internal token in `X-Codefly-Internal-Token`, the module
pod's projected token as `Authorization: Bearer`, and body
`{"prefix": "<module>", "binding": "<operation_audiences key>", "organization_id": "<org UUID>"}`
(the organization selector may be omitted for a tenant-pinned module). The gateway
brokers it to `ModuleCapabilitiesService/MintModuleOperationContext` and answers
`{work_context, expires_at, principal_id, tenant, audience, binding}` (RFC 3339
`expires_at`) with `cache-control: no-store` — snake_case, unlike the camelCase
`/modules/_work-context`, because consumers were built against this shape. It relays two distinct refusals: `401` when the module is not proven
(bad internal token, a missing or refused projected token, another workload, an
undeclared module) and `403` when a proven module names a
binding it may not mint with no person present. Every module exchange answers
`503` when accounts could not establish what the pod is running (`Unavailable`):
nothing was decided, and the module retries. What the
binding yields — audience, scopes, lifetime — is accounts' decision alone.

`POST /modules/_source-operation-context` is the source-delegation sibling, on
the same perimeter and headers, with body `{"prefix": "<module>", "source_id":
"<uuid>"}` or `{"prefix": "<module>", "delegation_id": "<uuid>"}` (exactly one).
It brokers to `ModuleCapabilitiesService/MintSourceOperationContext` and answers
`{work_context, expires_at, principal_id, owner_principal_id, tenant, audience,
binding, delegation_id, source_id}` with `cache-control: no-store`. Three
refusals stay distinct: `401` for an unproven module, `412` with body
`DELEGATION_MISSING` when the source has no active delegation to the module (a
person must reconnect it — read from accounts' `google.rpc.ErrorInfo`, never
from the message), and `403` when the delegation named is revoked or not usable
by the module — body `DELEGATION_REVOKED` or `DELEGATION_INVALID`, read from the
same `ErrorInfo`. Only those two reasons are relayed; any other denial is a bare
`403` with body `forbidden`, so the gateway never says more about a delegation
than accounts decided to. The design is in
[../../WORK_CONTEXTS.md](../../WORK_CONTEXTS.md#operation-contexts-from-a-source-delegation).

These three routes are the wire contract of the published module-authority
client (`saas-sdk-go/moduleauthority`), which mints here and exchanges on
accounts' `authority` endpoint — never with a Connect call to this gateway,
which answers 404 for every internal procedure. In the canonical repository,
`qualification/module-authority` drives that client against this gateway's real
handler and accounts' real internal tier and `authority` endpoint, each run as a
helper test from its own module (`TestModuleAuthorityContractGateway` here,
`TestModuleAuthorityContractHost` in accounts). Change a path, header, JSON
field, status or refusal body here and that qualification is what fails.

Current frontend payloads are prepared through the shared `frontendpayload`
module. Historical asset versions use Accounts' targeted internal read, with the
same binding/target identity and lease checks. Preparation is serialized and
bounded; four bundles cap cached content at 256 MiB, eight active handlers cap
held reads, and route snapshots retain only metadata. New versioned assets never
fall through to the mutable backend. The source comes from the render-owned
`artifact-cache` group: the native read-only cache `ROOT`, or in a Pod the
published bundle `REPOSITORY`, read as the workload's identity. A live cell read
of the published repository has not been qualified yet.

Follow [Upstream first](../../AGENTS.md#upstream-first) for backend, UI and playground changes.
