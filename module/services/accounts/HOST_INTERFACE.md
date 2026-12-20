# The host interfaces, served by accounts

The [solution app experiment](../frontend/code/SOLUTION_APPS.md) uses a
private native gateway route and a dedicated issuer request. It has no
published interface version and requires separate qualification on both hosts.

accounts implements the host interfaces published by `codefly-dev/authority`:
`codefly.dev/access@0.1.0`, `codefly.dev/artifact@0.1.0`,
`codefly.dev/audit@0.1.0`, `codefly.dev/authority@0.3.7`,
`codefly.dev/composition@0.2.1`, `codefly.dev/installation@0.5.0`,
`codefly.dev/notification@0.1.0` and `codefly.dev/session@0.6.0`, as
`module/module.codefly.yaml` declares them. The local authority implements the
same eight on a laptop. The shared conformance
suite (`libraries/conformance/go`) proves that the two agree, and the
declaration gate (`module-package verify-host-interfaces`, under Proof below)
holds each version named here and in the manifest to the version the interface
publishes at the authority revision `go.mod` pins.

## One authority core, two thin hosts

Every decision of the authority, composition and installation interfaces is
made by the shared authority core, `libraries/authority-core/go` in
`codefly-dev/authority`. The local authority runs that core over an in-memory
store. accounts runs it over Postgres. Neither host re-implements a rule:
child issuance (the owner's current grants within the binding, never widened),
owner-selected and installation-owned scopes, owner-aware audiences, consent
bound to a reviewed offer, role grants, delegations, transfer, method admission
and every revision and epoch that revokes are the core's.

What accounts adds, and where:

| Concern | Where |
|---|---|
| The core's records: modules, tombstones, the installations of every solution (a module's is accounts' own record), each consent's approved declaration per generation and offer digest (migrations 68, 78), role grants, delegations, epochs, owner-aware revisions, consumed nonces | migration 56 (`authority_core_*`, control-plane relations), migrations 68 and 78 (`authority_core_approved_modules`) and `pkg/infra/postgres_authority_core.go` |
| A module declaring no roles is installed by this host's own consent and its installation is accounts' own record (`installations`, kind `module`): an administrator's install, or a closure's, within the module envelope, retired by an uninstall or by a ceiling that no longer allows the organization. The core is configured with `HostInstallsModules`, so it installs no such module itself and reads those records live, with what each consent allows: an installation whose consent allows no capability is not active for the core, and the bindings it allows (the module's grant within the envelope, intersected with the consent, as the native mint reads it) bound every issue through them (`Installation.Bindings`). The revision the core seals to is accounts' own revision, plus the core's raise when a redelivery narrows the module or a detachment ends a grant (`authority_core_module_revisions`, which also keeps what the core attached to the installation, migration 71), plus the committed envelope revision, so a narrowed consent and an envelope write each end what was issued before them | `pkg/infra/postgres_authority_core.go` (`moduleInstallations`), `pkg/business/authority_core_consent.go` |
| Identity, read only: organizations, memberships, teams, and the name of the organisation role a member administers by (`admin`, `owner`) and nothing else. An organisation role decides administration only and reaches no module, so accounts' RBAC (role assignments, scope grants) is never handed to the core: a person reaches a module only through a role on an installation | `pkg/infra/postgres_authority_core.go` (`Member`, `memberRoles`) |
| Revocation levers shared with the product: the organization's authorization revision is accounts' own, and a person's epoch includes their principal revisions | same file |
| Who the caller is: the session the perimeter verified (`signedInPerson`), or a workload credential the execution reviewer reviewed (`workload`), bound to the organization the module envelope pins the module to | `pkg/adapters/host_interface.go` |
| The Work Context signing keys, as a ring kept in the store: the key the core and the Work Context service sign with, the keys `Keys` publishes (next, current, previous) and both verify with, read live at every verification, and the rotation that moves them (the core's `authority.Keyring` rules, one serialized transaction per step; `module/KEY_ROTATION.md`, "The Work Context key ring") | migration 87 (`work_context_signing_keys`), `pkg/business/work_context_keyring.go`, `pkg/infra/postgres_work_context_keyring.go`, `work_context_keys.go` |
| Delivery: the signed carrier and the authority document are verified and recorded by accounts' delivery owner, then composed in the core through the core's `delivered` package; every applied delivery is composed again when the core is configured | `pkg/business/authority_delivery.go`, `pkg/business/authority_core_delivery.go` |
| Audit: each change the core journals is recorded in the core's own transaction (`saas.authority.*`, `saas.module_delegation.*`); each decision the core makes for a caller is told to this host before the caller is answered (`authority.Config.Decisions`), which records issues and refusals and nothing else ([the authority's decisions](#the-authoritys-decisions-are-rows-of-the-audit-journal)) | `pkg/business/authority_core_audit.go` |
| The hop's admission keys: leased rows judged by the database's clock, published apart from the Work Context key; each registration proves its key once (its nonce is kept in `hop_admission_proofs`), and one key is pinned per hop instance (its pod) while its registration holds | migrations 55 and 58, `pkg/business/hop_admission_keys.go`, `pkg/adapters/host_interface_admission.go` |
| Work nobody is present for: the synthetic identities the host's operator configured and what each agent's tools declare, read live by the core (`authority.Config.SyntheticIdentities`, `AgentTools`) | migration 85 (`authority_core_synthetic_identities`, `authority_core_agent_tools`), `pkg/infra/postgres_authority_unattended.go`, `pkg/business/authority_core_unattended.go` |
| Tenancy at the perimeter: a member or an administrator of the organization a call names, before the core decides | `pkg/adapters/host_interface.go` (`requireOrgMember`, `requireOrgAdmin`) |

Who may hand this host a delivered module manifest is the `delivery` account
of the module's own namespace, by the cell's rule. A live manifest is carried
from that namespace alone. A **withdrawal** (`removed: true`) is carried from
the namespace of the module the binding last applied, **or from this host's own
module's namespace** — the same account that carries the module envelope. The
host module carries the composition: when the composition drops a module, its
namespace, delivery account and tree go with it, so nothing would be left to
carry its own withdrawal and the host would keep offering its last applied
generation. Everything else is held exactly as for any manifest — the release
signature and its domain pin, admission above the applied generation, the
ownership domain, the alias — and applying the withdrawal is the one existing
path (the target closes, its installations are revoked). Another module's
account carries neither a withdrawal nor a live manifest for a module it is
not (`pkg/business/solution_delivery.go`, `carrierNamespaces`).

The module registry the core reads is DERIVED each reconcile pass from the
applied module manifests, narrowed by the module envelope where a platform
administrator has written one (`pkg/business/module_principal_reconcile.go`).
A composed principal the envelope does not name is **withheld, not a failing
pass**: the pass applied every binding it was given, so the omission is
recorded on that binding's own row (`pending_reason`, through
`WithheldAuthorityReasons`) where an operator reads a delivery this host could
not take, and the pass returns no error for it. The host's own principal — the
module this host was composed as — needs no envelope grant: nothing mints as
the host through this registry, so its manifest's principal is entered nowhere
and leaves no row. A pass still fails for a defect in its inputs: an unreadable
manifest or envelope, a manifest that no longer verifies, a workload two
principals claim.

## Delegation lifetimes

`Delegate.ttl_seconds` reaches the shared core unchanged in seconds. Negative
lifetimes are invalid; positive lifetimes are clamped by the core before duration
conversion (default ceiling seven days); zero explicitly means until revoked.
Accounts persists the resulting expiry in `authority_core_delegations.expires_at`
(migration 62), with SQL NULL for the until-revoked case. Delegate, GetDelegation
and RevokeDelegation project `expires_at_unix` (zero only for no expiry) and use
`domain.Delegation.Active(core.Now())`, so a stored expired grant never reads as
active. Issuance and checking remain the core's decisions; this adapter adds no
permission or lifetime fallback. Browser-edge positive-lifetime requirements
remain owned by that edge.

Expiry stops fresh issuance from the delegation; it does not revoke capabilities
already issued. Newly issued delegated capabilities are also bounded by the
remaining grant lifetime at owner revision 7954; previously issued tokens retain
their signed expiry and verifier clock tolerance. The selected owner correction
f82a98e093ef uses one issuance instant for a finite grant's remaining lifetime
and root timestamps, so revision/seal-read latency cannot extend the signed
window. Verification, child derivation and post-sign grant checks remain live;
Accounts adds no deadline arithmetic. Parent exchange remains bounded by
the parent's remaining lifetime and scopes. Explicit revocation is the separate
operation that invalidates existing descendants through authority revisions.

Apply migration 62 before deploying this code, and keep expiry-bearing traffic
off old Accounts peers that ignore the stored timestamp. The down migration
discards expiry data: rolling back to indefinite delegation behavior is not a
behavior-preserving rollback.

## The interfaces, method by method

- **authority**: `Issue` for a person (the signed-in session, or a credential
  the gateway validated and states for one solution:
  [stated credentials](#a-stated-credential-is-issued-its-own-grants-at-one-solution)),
  a workload, an installation acting for itself (naming, when it does, the
  tools the capability is for), a parent token (a module's hop through its
  binding), a delegation, or a synthetic identity minted by an allowlisted
  workload ([below](#synthetic-identities-and-agent-bounds)); `Issue` and
  `Check` answer `synthetic`, so no callee infers it from a claim; `Check`, with a named method held to the audience's
  delivered method policy (advisory answers the refusal beside the context);
  `ListResources`; `Delegate`, `RevokeDelegation`, `GetDelegation`;
  `AttachResource`, `DetachResource`, `AuthorizeTransfer`; `Keys`;
  `RegisterAdmissionKey`.
  `Suspend`, `Resume` and `ListSuspensions` are the kill switches
  ([below](#kill-switches)).
- **access** (`host.access.v1`, 0.1.0): `Grant`, `Revoke`, `ListGrants`,
  `Forget`, `Check`, `CheckBatch`, `ListViewerGrants`
  ([below](#access-grants)).
- **composition**: `ApplyManifest`. A delivery the core would refuse to compose
  (for example a solution that declares no `admin` role) is refused before it
  is recorded. For a named method on an otherwise valid call, a missing
  authority document means there is no policy (`PermissionDenied`). A signed
  document with zero methods serves no such method (`NotFound`). Omitting
  the repeated methods field in that document is equivalent to an empty list.
  Accounts preserves this distinction when it stores and reloads a delivery.
- **installation**: `Current` (a module reads its own active installation in
  the tenant of a current parent addressed to it, proving itself by its
  workload credential), `Review`, `Install` (consent bound to the reviewed target,
  generation, revision, offer digest and a fresh operation id; on an active
  installation a fresh approval of a newer offer is an upgrade in place, see
  [the lifecycle](#one-lifecycle-for-every-role-gated-target)), `GrantRole`,
  `RevokeRole`, `ListRoleGrants`, `List`, `ListHeld` (a member's own
  navigation: each active installation of their organisation they hold a role
  on, granted to them or to a team of theirs, with those roles — the core reads
  their teams from the store, so leaving one drops an entry at once; holding
  nothing is an empty list, and a caller acting at another organisation is
  refused naming it). `OfferService`, the setup read beside
  it: `ListOffers` (an administrator's) and `ReviewOffer`, answered from the
  core's `ReviewOffer` with no floor of this host's own, so whoever the core
  answers (an administrator with the consent tuple, a member holding a role on
  the active installation without it) is answered here, and every refusal is the
  core's. The authority-owned `offers.Project` projects roles → operations →
  tools and the permission ceiling; `pkg/adapters/host_offers.go` only adapts
  its result to this host's wire messages, including installation role names from
  that same reviewed snapshot. Redelivery during conversion cannot replace them
  with a newer declaration. The local authority uses the same
  projection (authority #47 and #48, selected at `0ef857ee3ba5`), including
  Core's default tool exposure when no explicit metadata is declared. Accounts has no production
  tool-metadata reader, so `tools_composed` is false and the Setup UI says agent
  tools cannot be shown because this host reads no composed tool bindings — a
  limit of the read, never a claim that none is exposed or that the installation
  is fine. The ceiling is the solution's bindings alone; a module its
  declaration depends on is carried apart as an `edge_dependencies` entry with
  its presence, and the Setup UI lists both as the modules the solution reaches.
  A role with no capability is the core's answer that no delivered module
  declares an operation requiring what it grants. A read-only delivery remains to be qualified: the
  CLI treats a `runnable-bindings` consumer as an executor, including network
  reach; the Setup read must not create execution authority. The
  solution's side, `InstallableService`, is not served here.
- **artifact** (`host.artifact.v1`): `Approve`, `Authorize`, `Revoke`. A module
  proves itself by its workload credential and presents a parent capability the
  core issued, addressed to it, and the core decides
  (`authority.Service.DecideArtifact` over `decide.Artifact`), so this host and
  the local authority answer alike: a policy is a resource kind the module
  serves; approving and revoking need the person present holding that kind's
  `activate` action and a run its `run` action, on the whole kind, which is the
  whole requirement — no administrator tier; the installation is the module's
  own active one at the parent's organisation, a foreign and a missing one
  answering alike; an artifact's source is that installation's namespace, as
  `InstallationService.Current` names it; the digest is `sha256` of the
  identity's deterministic protobuf encoding, and every answer, `Revoke`
  included, carries the revision the artifact was approved at. accounts adds
  the records alone (`pkg/adapters/host_interface_artifact.go` over
  `business.ApproveHostArtifact` and its siblings, which keep no rule). The
  SaaS-only `ModuleCapabilitiesService` artifact path is a different face, with
  its own installed-policy semantics, and is not this decision. Consent is
  stored per organization, installation, module, policy and content digest
  (migration 61). The same content can have independent approvals under two
  policies; neither approval authorizes or revokes the other. An omitted
  artifact identity is rejected by the core as malformed.
- **session** (0.6.0): `SignIn` (fixture sign-in), `Current`, `End`,
  `OpenRoleView`, `OpenTeamCast`, `ListCastableTeams`, `ListFixturePeople`:
  accounts' own sessions. Fixture listing names the selected organization from
  its current stored record through the same scoped read as sign-in. It opens
  no session; disabled fixture authentication reads and lists nobody, and an
  organization read failure refuses the listing rather than returning a partial
  list or an empty display name.
  - **Expiry.** Every `Session` answered states `expires_at_unix`: the
    absolute expiry of the session's row (`sessions.expires_at`), which a
    refresh never slides; a role view's or a cast's is its own row's, which is
    its token's. No access token is signed past it (`auth.Identity.NotAfter`),
    so a role view or a cast ends no later than the session it was opened
    from, and a refresh near the absolute lifetime signs a shorter token.
  - **An ended or expired session is refused wherever a session is read.**
    `Current`, a person's `Issue` and every other call that acts as the
    signed-in person read the session from this host's own record
    (`requireOpenSession`, `business.Service.SessionEndsAt`), not from the
    bearer alone, so a revoked row or one past its expiry is `Unauthenticated`
    whatever the perimeter's revocation markers still say. One revocation is
    not an end: a member's role change in the organisation revokes the row
    (`organization_membership_changed`, so it is never refreshed) and leaves
    the session standing, answered by the membership read live, as the shared
    suite requires of a host (`Lifecycle.SetAdministrator`). A removal from
    the organisation, a platform-role or factor change, a suspension and a
    sign-out end it.
  - **End** revokes every standing row of the session's family and of every
    session opened from it, transitively (the core's role-view records name
    each view's parent), records `saas.authority.session_ended` in the same
    transaction, then writes the access-revocation markers. A marker that
    cannot be written is answered `Unavailable`, never as an ended session.
    The callers `OpenRoleView` refuses (an API key, an impersonated session,
    a resource-confined credential) are refused here.
  - **Grant epoch.** `grant_epoch` is a digest of what the core answers the
    session holds now, the derivation the local authority states: the person
    (organisation role, teams, cast), each installation the session holds a
    role on with its revision, its target's generation and the roles held, and
    each installation by composition of a module declaring no roles. It is
    read in one snapshot on every `Session` answered; this host keeps no
    counter that moves on every one of those changes (a role grant moves no
    revision).

## Kill switches

`Suspend`, `Resume` and `ListSuspensions` are decided by the shared core
(`authority.Config.Suspensions`). An administrator suspends a person, an agent
(a composed module or solution, optionally one release of it) or an
installation of their own organisation, and lifts what an administrator
placed. Suspending an organisation, or holding a subject in every
organisation, is the host operator's alone and is no call of the interface:
`business.Service.SuspendAsOperator`, `ResumeAsOperator` and
`SuspensionsAsOperator` are that path, and the operator reaches it through
`PlatformAdminService` (`SuspendAuthoritySubject`, `ResumeAuthoritySubject`,
`ListAuthoritySuspensions`; `pkg/adapters/platform_authority_suspension_rpcs.go`).

- **The operator** is a platform `super_admin` on their own session: never an
  impersonated one, and for the two switches only with a second factor no
  older than the step-up window (`RECENT_STEP_UP`; an API key has none and is
  refused). The suspension and its journal row name that administrator's id as
  the operator who acted. Reading the history asks for the role alone.
- **What it adds to an administrator's switch**: an organisation as the
  subject, an empty organisation (a person or an agent held in every
  organisation), and lifting a suspension whoever placed it. An organisation's
  administrator cannot lift what the operator placed.
- **No page.** The three procedures are Connect procedures with no REST
  mapping and no screen in the product's administration pages: an operator
  calls them with a client. That is recorded as unbuilt, not as served.

- **The record** is `authority_core_suspensions` (migration 82), written in
  the core's own transaction: one row when a suspension is placed, the same
  row once more when it is lifted, never deleted, in the order placed. The
  control plane holds no DELETE on it.
- **Enforcement** is the core's, read live in the snapshot each decision is
  made in: every issuance, every `Check` and `ListResources`, and every
  operation that takes a signed-in person (the core refuses a suspended
  person, or one whose organisation is suspended, with `PermissionDenied` and
  a reason starting `suspended: `). A suspension moves no revision, so a
  verifier built from the published keys alone does not see it: only a live
  check does.
- **Sign-in.** A suspended person is given no session: `Authenticate` refuses
  before it mints or begins a second-factor challenge, and
  `SwitchOrganization` refuses a move into an organisation the person is
  suspended at (`refuseSuspendedSignIn`, over the core's `SignInRefused`).
  Sessions already open are not ended by a suspension; every operation on
  them is refused, and lifting it restores them.
- **Journal.** `saas.authority.suspension_placed` and
  `saas.authority.suspension_lifted` are written in the transaction that
  writes the suspension, naming the suspension, the subject and its kind,
  where it holds, who acted and whether as the operator, when and why.

## Synthetic identities and agent bounds

Both are decided by the shared core. This host keeps the two records the core
reads (migration 85, control-plane relations) and the operator's acts that
write them. Neither act is a call of a host interface, and **no product
surface calls them yet**: an operator has no page or RPC for them in this
release, which is recorded as unbuilt, not as served.

- **A synthetic identity** is an unattended test identity with no person
  behind it: a row of `authority_core_synthetic_identities` naming its id, its
  one organisation and the modules whose workloads may mint it
  (`business.Service.ConfigureSyntheticIdentityAsOperator`). Its id opens
  with `synthetic:`, which the table checks and the operator's path refuses
  anything else for; a person's id is a UUID, so no person is ever admitted
  under one. It signs in nowhere, holds no organisation role, and holds what
  an administrator grants it on an installation, as anyone does.
- **Minting** is `Issue` with `synthetic`, by a workload credential. The core
  decides it (`IssueForSynthetic`): the workload's module is one of the
  identity's minters, a delivered module installed at the identity's
  organisation, and the work is in that organisation. What was minted is
  refused at its next check once the identity is removed, or its minter is
  suspended, uninstalled or withdrawn.
- **Removal** (`RemoveSyntheticIdentityAsOperator`) deletes the row and ends
  every role granted to the identity in **one transaction**: the core's
  `ForgetSyntheticIdentity` joins the serializable control-plane transaction
  the removal opens (`AuthorityCoreStore.Write` joins a transaction of its own
  kind), so the row, each grant, the core's `saas.authority.role_revoked` for
  each and this host's `saas.authority.synthetic_identity_removed` commit or
  roll back together. An identity configured again under the id starts with
  no role. The store also refuses a role grant to a `synthetic:` id nothing
  configures, read in the transaction that writes the grant, so a grant
  racing a removal cannot outlive it. A removal is a deleted row: it holds
  across a restart.
- **An agent's tools** are a row of `authority_core_agent_tools` per
  organisation and installed solution (`DeclareAgentToolsAsOperator`,
  `WithdrawAgentToolsAsOperator`): each tool's name, the audience it is held
  at and the kinds and actions it names there. The core caps every capability
  an installation acting for itself is issued by it, and refuses one already
  issued once the declaration narrows (`authority.Config.AgentTools`). No row
  is no declaration; a row of no tools is a declaration of nothing. A
  declaration is kept only for a composed solution installed at the
  organisation, and while an organisation keeps one that bounds no agent any
  more (its solution was uninstalled or withdrawn since), an agent of that
  organisation with no declaration of its own is refused, never left
  unbounded.
- **Bounds are enforced, never observed.** This host is not the local profile
  (`LocalProfile: false`): the core refuses to observe agent bounds here.
- **Journal.** `saas.authority.synthetic_identity_configured` and
  `_removed`, and `saas.authority.agent_tools_declared` and `_withdrawn`, are
  written in the transaction that makes the change, naming the operator. An
  issue or a refusal made for a synthetic identity is the row it is for
  anyone, marked `synthetic: true` and, for a mint, naming the `minter`
  ([the authority's decisions](#the-authoritys-decisions-are-rows-of-the-audit-journal)).
- **Open: the core's read of a synthetic identity inside a transaction.** The
  core reads a synthetic identity from inside a store transaction and hands
  this host's source the context, not the transaction. Inside a question's
  snapshot (every `Issue` and `Check` of the interface) the read is answered
  from that snapshot. On any other path it is a second read transaction
  opened while the first is held, for an id in the reserved namespace alone.

`pkg/infra/postgres_authority_unattended_test.go` holds the records on the
store (the removal's one transaction, with a record that cannot be written
rolling back the row and the grants; the restart; ids that are no UUID), and
`pkg/business/authority_core_unattended_test.go` the agent's declaration rule
and the journal's mark.

## Access grants

The access interface is decided by the shared access core
(`libraries/authority-core/go/access`) over the authority core and the same
store (`business.Service.AccessService`, `pkg/adapters/host_interface_access.go`).
The module serving a kind asks with its workload credential and forwards the
Work Context of whoever is asking; nothing in a request names the viewer.

- **The record** is `authority_core_access_grants` and
  `authority_core_access_revisions` (migration 83), in the authority core's own
  transaction (`pkg/infra/postgres_authority_access.go`): one grant per
  organisation, reference and subject, and each organisation's count of the
  changes made to its grants. An uninstall forgets the installation's grants
  in the transaction that uninstalls it (`access.Journal`), so a reinstall,
  which keeps the installation's id and principal, revives none.
- **A team's grant follows its membership live.** The core reads a viewer's
  teams from `team_members` in the snapshot it decides in, so a member removed
  from a team is denied on the next check.
- **Revision minimums are not served.** The store orders the changes to the
  grants, and keeps no order of every other change that can alter a decision
  (a team's members, a role). So `access.Config.MinRevisions` is false: a
  request naming `min_revision`, `item_min_revisions` or `FRESHNESS_HEAD` is
  refused `FailedPrecondition`, never ignored, which is what the suite holds a
  host that does not serve them to (H21). This host does not run
  `RunAccessRevisions`.
- **An installed-content read is decided on its owner alone.** accounts has
  an installed content-read class ([AUTHZ.md](./AUTHZ.md), "Explicit installed
  content-read delegation"), minted by its own Work Context service
  (`exchangeInstalledBinding`) and sealed against that service's records. The
  authority core cannot verify a context of it: it holds neither the binding
  (`installed-read/...` here, `<organization>/<module>/<binding>` there) nor
  the hop's principal (the module's registry id), and it reads the
  authorization revision and the seal from records of its own. So the access
  core is given this host's verifier for the class, at the seam the contract
  gives a host (`access.Authority` and `access.Config.InstalledContentRead`;
  `business.accessAuthority`, `authority_core_access_installed_read.go`):
  - a context naming an `installed-read/` binding is read back at full
    strength by the Work Context service and its binding resolved live, the
    verification `CheckWorkContextRecordAccess` already holds the class to;
    every other context stays the authority core's;
  - the module asking is held to the core's rule over the core's records (the
    one module serving every kind named), and the context must be addressed
    to it;
  - a kill switch standing on the organization, the person or the exchanging
    module's installation refuses the question, since the core's own check of
    them is not run on this path;
  - the owner counts themselves and their teams, and holds by scope only what
    the serving module attests they own, when that module checks owners: the
    capability's unscoped read is a ceiling, never a selection;
  - the installed module is no subject of the decision, and a context whose
    binding names the class and no longer resolves is refused, never decided
    as ordinary delegation.

  The harness names the class to the suite (`AccessCase.InstalledRead`), so
  the owner-alone leg of H11 runs through the production path (a person's own
  session at the reader module, the module's exchange through its
  `content_read` binding, and an envelope revision that drops the binding).
  `testInstalledContentReadIsDecidedOnItsOwnerAlone` holds the rest: the
  reader's own document allowed, a stranger's denied, a write and a module
  that does not serve the kind refused, a suspended person refused, a dropped
  binding refused. The class is an envelope's to declare and an envelope is
  every module's ceiling, so the access suite runs among the harness's last
  cases.
- **Journal.** `saas.authority.access_granted`, `access_revoked` and
  `access_forgotten` are written by the access core's own journal hook
  (`access.Config.Journal`, `business.Service.journalAccess`), in the
  transaction that makes the change, as every other authority change here is:
  a change that does not commit records nothing, and a record that cannot be
  written fails the change. A grant made and a grant revoked are each one
  record under the grant's id, filed under the person who made the change and
  naming the serving module, the reference, the subject and the actions (who
  granted it, on the grant's record). The grants on a reference its module
  removed are one `access_revoked` record under the reference, saying how many
  ended and whether every version went. An uninstall ends the installation's
  grants through `access.EndInstallationGrants`, in the uninstall's
  transaction: one `access_forgotten` record under the installation, naming
  each grant ended and the reference it was on. The core hands each list
  joined by commas, with a comma or a percent sign inside a name escaped
  (`access.JoinNames`); this host reads it back with the core's own reader
  (`access.SplitNames`) and records an array, so a reference whose id holds a
  comma is one entry, spelled as it was granted, and the lists of one record
  line up entry for entry. Past the core's limit of 256
  grants a record names none: it carries the count and `grant_ids_sha256`,
  the SHA-256 of the grant ids sorted bytewise, each followed by a line feed
  (`access.GrantIDsDigest`), which whoever holds the ids recomputes in any
  order. The hook is handed every grant ended (`domain.Event.Ended`); this
  host records the detail alone and keeps no row per ended grant.
  `testHostAccessJournal` reads each of the four from the audit journal, and
  recomputes the digest from the ids it was answered.

## Teams, and teams fed by identity-provider groups

A team's role on an installation is its members' access, read live: the core
reads a person's teams from `team_members` in the snapshot each decision is
made in, and a `team_members` row inserted, removed or changed moves the
person's authorization revision in the same transaction
(`team_members_bump_authorization_revision`), which the core's person epoch
includes. So everything issued through a team is refused on the next check
once the person leaves it, whoever wrote the row, and there is no second
write that could be lost between the directory change and the epoch.

The row moves that person's revision and nobody else's
(`86_team_member_person_revision`). Until migration 86 it also moved the
organisation's, which every capability minted in the organisation is sealed
to, so one person joining or leaving one team ended every member's
capabilities. The person's revision alone is enough because whatever derives
from a person's membership of a team is sealed to that person: the core seals
a capability to its owner's epoch, and reads the owner's teams only when it
decides for that owner (a root, a cast or role view of theirs, a module's hop
on their chain, a delegation they gave); accounts' own Work Contexts are
sealed to the greater of the organisation's revision and the owner's, both
drawn from one sequence, so the owner's moving alone passes every value
sealed before; the readable-source cursor digests its subjects' revisions.
What a cast by somebody who is no member holds comes from the team's grants
and from what they could grant, not from anybody's membership, so a member
leaving does not end it; the core re-reads that rule at every check of a
cast. What the team itself is or holds still moves more: revoking a team's
role moves each member's grant epoch on the installation, and creating,
re-parenting or deleting a team moves the organisation's revision
(`teams_bump_authorization_revision`, unchanged), so a deleted team still
ends every capability in the organisation as well as moving each former
member's own revision through their removed rows.

A team can follow a group of the organisation's identity provider
(`identity_provider_group_teams`, migration 84;
`pkg/business/identity_provider_groups.go`). An administrator maps a group to
one of the organisation's own teams (the mapping references the team with its
organisation, so it can name no other organisation's). One group feeds one
team (migration 89): a group that already feeds another team is refused.
Teams no group feeds are untouched.

Every application of a person's groups goes through the authority core's
versioned group feed (`authority.Service.ApplyVerifiedGroups`), over Postgres.
The core refuses an answer older than the one applied to the person
(`ErrStaleGroups`), one at the version applied that names other groups
(`ErrConflictingGroups`) and one of another baseline than the organisation's
(`ErrOtherBaseline`); it decides the person's teams, has this host's directory
record them with the answer applied (`authority_core_group_answers`,
`authority_core_group_baselines`, migration 89), moves the person's epoch and
journals the change (`saas.team.identity_provider_groups_applied`). This host
runs all of it in one SERIALIZABLE transaction, under the lock every mutation
of that membership takes: the mapping read, the membership rows, the answer
recorded, the epoch and the audit record commit together or not at all. Only
the person whose groups changed loses what they were issued.

An answer reaches the feed one of two ways:

- **A sign-in.** The OAuth code sign-in (`Authenticate`) reads the groups the
  provider's verified token asserts and applies them to the organisation the
  sign-in resolved into, before any session is minted. The claim read is
  configuration: `IDENTITY_GROUP_CLAIM` for the deployment's provider, the
  `groups` key of an organisation provider's claim map, `groups` by default.
  The claim is a JSON array of strings or one string. A token that carries it
  empty says the person is in no group; a token without it (or with a claim
  the provider moved out of the token, as Entra ID does past its group limit)
  says nothing and changes nothing. If an answer cannot be applied, the
  sign-in is refused. A token carries no counter of the provider's, so the
  feed's version on this path is the host's own, per person and organisation:
  the order in which the host verified the person's assertions and committed
  them. An assertion naming the groups already applied keeps the version
  applied; one naming other groups takes the next.
- **A provider's own counter**
  (`ApplyVersionedIdentityProviderGroups`): held to the feed's rules on the
  store. Nothing delivers one in this release: there is no SCIM endpoint.
  A provider whose counter starts again is moved to its new baseline by the
  host's operator (`RebaselineIdentityProviderGroups`, journaled as
  `saas.team.identity_provider_groups_rebaselined`).

**What a sign-in cannot assert.** It is the provider's answer about the one
person signing in, at that moment. A person the provider removed from a group
keeps the team, and what they were issued through it, until their own next
sign-in; one who never signs in again keeps the membership. Nothing lists a
group's members, and a refresh of this host's session does not ask the
provider again. Two sign-ins of one person verified at the same moment apply
in the order they commit, not the order the provider issued them. The
header-JWT sign-in and the fixture sign-in feed no team. No administrator
interface maps a group to a team yet: the mapping is a service call.

`pkg/adapters/host_interface_teams_test.go` holds these on the conformance
harness's host: a removal on the next check and for that member alone, where
the capability another member was issued before the removal passes its check
after it and after the return, and the return revives nothing; a team's role
being exactly what the team is granted; a membership row and the epoch in one
transaction, including a row removed by plain SQL and a write that does not
commit; a removal racing issuance, where a failed issuance answers
`PermissionDenied`, `Aborted` or `Unavailable` and nothing else; a module's
hop on a member's chain, refused once the member leaves while its hop on
another member's stands; a cast kept in the store, a member's cast ending
with the membership while an administrator's cast onto the same team stands,
and a role view that never widens; two organisations' teams in one store,
where a membership change in either ends nothing in the other; a deleted
team; and group-fed teams (add, remove, no change, a crash before the commit,
concurrent applications, another organisation), none of which ends anything
of another person's.

## A module's own audit events and notifications

`host.audit.v1` (`codefly.dev/audit`) and `host.notification.v1`
(`codefly.dev/notification`) are the two optional host interfaces a composed
module calls as itself. Neither is authority: nothing in them issues or checks
a capability, no decision of the core reads what they keep, and the ids they
answer are refused as tokens. They are served on the Connect listener beside
the other interfaces (`pkg/adapters/host_interface_services.go`,
`pkg/business/host_services.go`).

- **The caller** is a composed module, proved by the workload credential in
  the request (`actor_credential`), attested as every other interface call
  attests a workload (`workload`). A call with no credential, a credential
  the reviewer refuses and a person's session are all `PermissionDenied`.
  A module this host does not serve (one the store holds under the in-process
  enforcement profile that the configuration no longer lists) is answered
  nothing here either: once its credential is attested, the authority core is
  asked its one question (`authority.Service.ServedModule`) and its refusal,
  `PermissionDenied` naming the module and why, is the answer. This host
  keeps no list of its own for it.
- **Where.** Each call but `DeclareEventTypes` names an organisation, and the
  module must hold an active installation there, read from the core's own
  installation record; a module the registry pins to one organisation acts
  there alone. Anything else is `PermissionDenied`, the same for an
  organisation this host holds and one it does not.
- **Declared event types** are each module's whole set, which a declaration
  replaces (`host_audit_event_types`, migration 90): a type left out is no
  longer emitted, and `Emit` of an undeclared type is `NotFound`. It is not
  the registry of `audit_event_types`, which is additive and bound per
  namespace by the operator; a change of the set is journalled
  (`saas.module.audit_types_declared`).
- **An event** is one row of `audit_events`, type `saas.module.event_filed`,
  written by the durable emitter in the organisation's transaction: the actor
  is the module's principal as a `system` actor, the resource is the module,
  and the payload carries the module, its declared `type`, `occurred_at`, and
  the module's claims (`subject`, `actor`, each `detail` as `key=value`).
  `subject` and `actor` are personal fields an export redacts. The row's
  resource id is the subject only when it is an identifier and not a locator,
  the journal's rule for that column. Like every row of the journal it is
  read by the organisation's audit readers, exported, retained, and delivered
  to the organisation's webhook subscriptions.
- **A notification** is one in-app row per recipient (`notifications`), made
  by `CreateNotification` as a product notice: a recipient who turned in-app
  notifications off is written none. `NotifyUser` tells the person named when
  they are a member of the organisation and nobody otherwise, answering the
  same either way; `NotifyOrgAdmins` tells each member holding the `admin` or
  the `owner` role as of the call. The request is one row of the journal
  (`saas.module.notification_requested`) whose id is the notification's,
  carrying the counts and never who was told.
- **The link** is a path within the module's own page. This host serves a
  module's page at `/s/<module>` and routes nothing beneath it, so the stored
  destination is `/s/<module>#<link>`: the page reads its own path from the
  fragment. A link that is not one same-origin path is `InvalidArgument`.
- **Idempotency** is the journal's own guard (`audit_event_idempotency`), per
  organisation, event type and the module's key: the same key answers the
  event, or the notification, first recorded. A keyed notification's rows are
  written before its journal row, each under an id derived from the
  notification's, so a call that fails between the two is repeated safely.
- **Delivery is the inbox and nothing else.** No email, message or text is
  sent for a module's notification: the external transports of
  `pkg/notificationdelivery` are not wired to it
  ([NOTIFICATIONS.md](../../NOTIFICATIONS.md)).

Not held: a module that is suspended by a kill switch still files events and
asks for notifications (neither interface is a decision of the core); two
calls racing with one new idempotency key and two different people can each
write a row before either records the request; and whether a module's page
reads the fragment is the page's own, which nothing here checks.

## Profiles claimed

`TestMain` of `pkg/adapters` declares what this host claims of the shared
suite (`conformance.Main`): every profile, `core`, `installations`, `access`,
`production`, `audit` and `notifications`. `audit` and `notifications` are the
suite's two optional host interfaces, one case each
([A module's own audit events and notifications](#a-modules-own-audit-events-and-notifications)).
A run of
every test of the package checks the claim (a required entry point or a case
of a claimed profile that never ran fails the binary); a run narrowed with
`-run` cannot, and fails under `CONFORMANCE_REQUIRE_CLAIM=1`, which `make
verify-host` and CI set.

### The production profile

`TestAccountsPassesTheProductionProfile` runs `conformance.RunProduction` once,
as one fixture, on a host of its own: accounts started over its own database
by a harness that can stop it and start it again
(`host_interface_production_restart_test.go`). A start builds everything
accounts builds when it starts (store, service, fixture applied again, delivery
verifier, servers, a listener) from configuration values and Postgres alone,
and every hook acts on the start that serves when it is called. A start is
keyed as `work.go` keys the binary: the one signing key is handed to the
permissions plugin under the minter's id for it, and building the servers
(`NewGrpServer`, `configurePermissionServerKeys`) is what opens the Work
Context key ring and builds the authority core; the harness calls neither
itself, and a healthy start logs no error. Two things outlive a start because they are not the
host's: the key service that seals the ring's key versions and the identity
provider.

| Part of the fixture | What drives it |
| --- | --- |
| `Keys` | the ring's own steps (`PublishNextWorkContextKey`, `PromoteWorkContextKey`, `WithdrawWorkContextKey`) on the rows of `work_context_signing_keys`; the key service behind them is a cipher in the test process, at the seam production binds its key service (`keyservice.Sealer`) |
| `Restart` | the harness's stop and start; `Uninstall` is the operator's `UninstallAsHost` for a solution and a delivered withdrawal for a module; `SingleUse` is signed with the key the serving start signs with and spent in the replay store in Postgres |
| `Groups` | a fake OpenID Connect provider; a change of a group reaches the host at the person's next sign-in through it, which is how this host learns of one |

Nine of the ten cases pass. **One does not, and it is left failing by name
rather than made to pass:**

> a second process over the host's durable state is refused while the first serves

Accounts is not a host one process serves. It is built to run as replicas over
one Postgres, each deciding every authority question from that store, and it
holds no single-writer lock: a second start beside the first starts, which is
what a second replica and every rolling deployment are. The profile's own
document allows exactly this ("have one process decide from its durable state,
or replicas over one store"; "A host that needs more than one process runs
replicas over a store they share and holds it to `storetest`, as Accounts
does"), and names the gap itself ("Replicas. The restart cases prove one
process over its store, and that a second one is refused"); the case as
written (`production.go`, `secondProcess`) admits only the first of the two
designs. The hook answers truthfully that the second start started. A lock
taken to satisfy the case, or a hook that answered an error nothing produced,
would be a false pass.

What the case is after is that no process goes on deciding from memory what
another revoked. This host holds that with **two operating-system processes**
(`host_interface_two_processes_test.go`, the last part of
`TestAccountsKeepsAcrossARestartWhatNoSharedCaseRestartsItOver`): the test's
own process, and the test binary run again as a second replica
(`TestAccountsReplicaProcess`, a helper the package's `TestMain` serves and no
test of the package; `host_interface_replica_process_test.go`) over
the same Postgres, handed the configuration as values in a file (the fixture's
name, the signing key's seed, the key service's key, the coordinate, the pods
the cluster runs). The second runs the same start, serves the package's real
servers on its own listener, and has its own module registry, audience
vocabulary and view of the key ring. Every question is asked over a process's
listener, and every change made through one is read at the other on its next
call, with no wait except the stated one:

| Made through one process | Held at the other, over the wire |
| --- | --- |
| nothing | each admits what the other issued; both list the same installations at the same revisions and report the same authorization revision for one capability; no revision goes backwards (checked after every row below) |
| a role revoked (first, then granted and revoked through the second) | `Check` of what was held and `Issue` answer `PermissionDenied` |
| a person suspended, then resumed (through the second, then the first) | `Check` is refused as suspended and sign-in fails; lifted, `Check` passes |
| a session ended (first) | `Check` of what it was issued and `Issue` on its bearer answer `Unauthenticated` |
| a single-use capability spent (at the first, then one at the second) | `Unauthenticated`, `already consumed` |
| a delegation revoked (one through each) | read as not standing; the other stands until its own revocation |
| a key published, promoted and withdrawn (first) | the published key is in the second's `Keys`; what the promoted key signs passes the second's `Check` at once; the second signs with the promoted key within its follow interval (5 s, waited for on the condition; 3.8 s in the run recorded) and what it signs meanwhile passes the first's `Check`; the withdrawn key leaves the second's `Keys` and what it signed is `Unauthenticated` there |
| a member removed from the organisation (first, whose membership cache is made to answer "member" for ever) | `Issue` on her session and `Check` of what she held are refused at both |
| a module withdrawn (delivered to the first) | `Check` of a capability addressed to it is refused at the second before any delivery pass of its own; its workload's credential is answered `Unavailable` there (the registry fence) and `PermissionDenied` at the first; its workload cannot hop |
| a solution withdrawn (delivered to the second, while the first's native audience vocabulary still names it) | `Check` and `Issue` are refused at both |
| an installation uninstalled by the operator (first) | `Check` and `Issue` are refused at the second, which lists it as the first does |

The store both read is held to `storetest.Run`, `RunSuspensions` and
`RunAccess` (`make verify-host`), and the key ring to
`TestTwoProcessesReadOneWorkContextKeyRing`.

The replica form of the shared case is written as a patch to the suite
(`RestartCase.Replica`, a second process's connection, in place of
`SecondProcess`), proposed to the authority repository and not part of any
released suite. Run against it with `Replica` wired to the second process
above, this host passes all ten production cases; the reference local host,
which uses `SecondProcess`, still passes all ten. Until a suite with it is
released the committed hook stays `SecondProcess` and the case fails by name.

What a replica does hold in memory, and for how long it can differ from
another:

| In memory | Behind another replica by at most | Meanwhile |
| --- | --- | --- |
| the key it signs with | 5 s (the follow timer) | it signs with the key it followed last, still published as previous and admitted; if that key is withdrawn inside the window, what it signs is refused everywhere (closed) |
| the module registry of the native Work Context paths | one delivery pass (30 s by default) | a decision compares the registry with the committed envelope revision and the applied generations and is refused `Unavailable` until the replica's pass (closed) |
| the declared solution audiences of the native mint | 120 s (`HostAudienceCacheBound`) | the native mint's audience gate still names a solution another replica withdrew (open at that gate alone). No authority-interface handler reads it: with the vocabulary still naming a withdrawn solution, `Issue` and `Check` at it are refused (the two-process test) |
| organization membership (the native RBAC gate, and the member gate in front of a person's `Issue`) | one cache notice; 5 s if the notice is lost; 30 s if the invalidation fails | a removed member's cached role is served to the native surfaces (open there). It issues and admits no authority capability: the removal ends every grant the member held in its own transaction, and their sessions, which every `Issue` and `Check` reads from the store, so with a cache that answers "member" for ever both are refused (the two-process test) |

Nothing the authority interfaces decide (`Issue`, `Check`, role and access
grants, suspensions, delegations, ended sessions, the published keys, spent
capabilities) is read from a replica's memory.

## The authority's decisions are rows of the audit journal

The core keeps no record of what it decides. It tells this host each decision
it makes for a caller (`authority.Config.Decisions`, wired in
`newAuthorityCore`), once per call, after the decision and before the caller is
answered, and `recordAuthorityDecision` (`pkg/business/authority_core_audit.go`)
makes it a row of the journal the host already keeps:

- **An admitted check or resource listing is not recorded.** Every served call
  makes one.
- **An admitted issue** is the record it always was: `saas.work_context.task_started`,
  or `saas.work_context.child_session_started` for one more hop on a presented
  capability and for a page's call through its target's binding, written in the
  organization it was issued in. The row names the decision kind and target
  audience. A person is recorded as the acting user. A workload is recorded as
  the system with its principal in the payload, including when that principal
  is a UUID. It is written before the capability is handed
  out: an issue the journal does not take answers `Unavailable` and hands out
  nothing. The adapter no longer records it a second time.
- **A refusal** (of an issue, a check or a resource listing) is
  `saas.authority.decision_refused` in the organization it was decided in, as
  the person who asked when a person did, with the decision's kind, its code and
  reason, and whatever of owner, actor, audience, binding, operation, method,
  installation, task and delegation was known. It is an observation: the
  refusal stands whether or not its row could be written.
- **A capability that did not verify proves nothing it says.** A refusal the
  core marks `Claimed` (an expired, revoked or misaddressed capability) is filed
  under no organization, recorded as nobody's, with the organization and actor
  it claims in the payload beside `claimed: true`. So is a refusal naming no
  organization of this host. No tenant reads a row filed on a claim.
- **A probe is no decision.** Where this host asks the core a question whose
  answer it discards (a legacy mint held to what the core would issue, a
  source's governing scope, the whole holding a key is cut to), the context is
  marked `business.AuthorityProbe` and nothing is recorded: the operation that
  asked records what it did.

- **An observer may be told every decision.**
  `business.Service.SetAuthorityDecisionObserver` sets an in-process tap that
  is told each decision before the journal decides what of it to record,
  admitted checks included. Nothing in a running host sets one: the
  conformance harness does, because the suite reads admitted checks and this
  journal records none.

`pkg/business/authority_decisions_test.go` holds each of these.

**The hop's own refusals are rows too.** What the hop's front door refuses
itself never reaches the core: a call with no Work Context, a module the hop
does not stand in front of, a method no route serves, an authority that did not
answer in time, an admission that cannot be signed, a module that did not
answer. The hop library hands each to a sink (`forward.Config.Refused`). In a
cell the hop is the gateway, which keeps no journal, so its sink calls
`WorkContextService/RecordHopRefusal` (internal tier, the cluster-internal
credential, `pkg/adapters/hop_refusal.go`), and the refusal is the same
`saas.authority.decision_refused` row with `decision: hop`: in the organization
of a call whose identity the authority had checked, under no organization for
one read from a Work Context nobody verified or carrying none. A refusal the
authority made and the hop passed on is not sent: it is recorded above. What a
module refuses after the hop forwarded the call is the module's own.

## A stated credential is issued its own grants at one solution

No caller credential is forwarded to a solution. For an API key and for a token
an authorization grant bound to one solution's resource, the gateway states
what it verified under its own credential and asks `Issue` for the capability
the solution is handed instead
([../auth-gateway/AGENTS.md](../auth-gateway/AGENTS.md#what-a-runtime-registered-upstream-receives-and-what-it-does-not)).
`issueForStatedCredential` (`pkg/adapters/host_interface_stated.go`) decides
it, and the core issues it as for a person:

- **An API key** carries its scopes within what its owner holds at the
  solution through their role on the installation: each `<kind>:<action>` of
  the key, wildcards honoured, keeps that action of that kind. A scope the
  owner does not hold adds nothing, and a key whose scopes hold nothing there
  is refused. An ask naming scopes is held to what the key carries. Admission
  lets a key reach `Issue` and no other method of the interface
  (`enforceAPIKeyScopePolicy`): this is the one operation that holds a key to
  its scopes in what it answers.
- **A resource-bound token** is issued what the person holds at the solution
  its resource names, on its own open session, and at no other audience. It
  must arrive with the installation the perimeter admitted it under.
- **Both are issued at a solution alone**: never at a module (reached through
  the hop, by a person present), never for a page's call or through a binding.
- **An impersonated session, and an identity acting on someone's behalf, stay
  refused**, whatever credential carries them. Every other method that reads a
  person (`signedInPerson`) still refuses a key and a confined credential.

A refusal this host makes itself here, before the core is asked, is recorded
as the core's own would be. `pkg/adapters/host_interface_stated_credential_test.go`
holds the rules against the real core.

## Proof

- The shared suite runs against accounts in
  `pkg/adapters/host_interface_conformance_test.go`, with every package's
  dependency tests, at the authority revision `go.mod` pins: accounts booted over
  its test store, its Connect listener on an ephemeral port, modules and
  solutions delivered as the CLI delivers them, and the fixture's installations
  performed through the core.
- Every module the harness or the suite delivers is installed at both
  fixture organizations by their administrators through accounts' own install
  path (`Fixture.InstallModule`); `conformance-idle` stays installed nowhere.
  The harness proves a module workload is issued nothing where it is not
  installed, nothing past the organization the envelope pins it to, and
  nothing after an administrator uninstalls it, when what it was issued fails
  its next check.
- The solution-principal target (`RunSolutionPrincipalTarget`) runs in the same
  harness. A person leaving a team or the organization goes through accounts'
  own production paths (`RemoveTeamMember`, `RemoveOrgMember`): the narrowing
  applies at once, the next issue no longer carries what the membership gave,
  and the removal is in the audit journal naming the person removed.
- Installation conformance changes the administrator's live role through the
  normal membership upsert, retaining the session and membership. The shared
  suite checks revocation after review and while acknowledgement is paused;
  restoring the role permits the unchanged pending approval to resume.
  A member without that role receives `PermissionDenied` with a reason naming
  the required organization administrator or owner role.
- `.github/workflows/ci.yml` (`host-interface-conformance`, the required
  context "Host interface conformance (authority main)" and a release gate)
  runs the suite at authority main, whenever main contains the pinned revision,
  on every pull request and merge-queue entry; the same suite at the pinned
  revision runs with accounts' tests in the Codefly quality phase.
- Before that suite, the same job runs the declaration gate, `module-package
  verify-host-interfaces` (in `module/tools`, with its own tests in
  `modulepackage/host_interfaces_test.go`). It reads
  `interfaces/<name>/interface.codefly.yaml` at the pinned authority commit,
  resolved in the clone the job already makes (a pin on an unmerged authority
  branch is fetched by its full id instead), and refuses: a version
  `module/module.codefly.yaml` declares above the one published there (a
  claim no suite proved); a version in another major.minor than the published
  one (passing 0.5.0's suite runs no 0.4.0 suite); an interface the pin does
  not publish; authority libraries pinned at more than one release, replaced
  or excluded (`go.mod` pins the suite, the core it decides with, the client,
  delivery and resources at one release, and the require line must be what
  runs); and an opening sentence of this document naming another version than
  the manifest. A declared patch below the published one, within the same
  major.minor, is a notice, never a failure: the pin may move to run a newer
  patch's suite before the declaration follows it, and the declaration never
  moves first. One release is the suite's commit. Authority tags a library
  only when it changed, so its release tags sit on more than one commit; a
  library pinned at an earlier commit is accepted only when its content there
  is byte for byte its content at the suite's commit (both are downloaded
  through the go command and hashed as `go.sum` hashes them), which is a
  `go.mod` building exactly what pinning every library at the suite's commit
  would build. A library that differs is refused by name. The half that needs
  no interfaces tree, one revision in `go.mod` and
  this document agreeing with the manifest, also runs with the `module/tools`
  tests in the module-package job.
- Last recorded runs, from `module/services/accounts/code` on 2026-12-09, with
  the codefly-started test store:

      CONFORMANCE_REQUIRE_CLAIM=1 GOWORK=off go test -count=1 -timeout 90m -v ./pkg/adapters

  - At authority `383955f6b6ef`: the whole package passed with the claim
    checked (`conformance: claimed and ran [core installations access]`): 237
    cases one level under the suite test (the shared suite, the artifact,
    solution-principal and access entry points, and the cases beyond the
    suite), 572 subtests at every depth, failed 0, and one subtest skipped by
    the suite: the owner-alone leg of H11, which is **not proven** here
    ([access grants](#access-grants)). 271 s.
  - At authority `7d5e322fb126`, the revision `go.mod` pins now: the whole
    package passed with the claim checked (`conformance: claimed and ran [core
    installations access]`): 241 cases one level under the suite test, 598
    subtests at every depth, failed 0. Three subtests are skipped by the
    suite: the two profiles this host does not claim (`audit` and
    `notifications`, one case each, reported as not run) and the owner-alone
    leg of H11, which is **not proven** here ([access grants](#access-grants)).
    The three unattended-work cases that were red at this pin now run and
    pass: "a synthetic identity is minted only as configured, never signs in,
    and is journaled as synthetic" (`core`), "an agent is capped by what its
    tools declare, enforced at Issue and at Check" and "a suspended
    organisation, agent, synthetic identity and minter stop unattended work
    at Issue, at Check and at a hop; lifting restores" (`installations`)
    ([synthetic identities and agent bounds](#synthetic-identities-and-agent-bounds)).
    293 s.
  - Same pin, same day, after the case beyond the suite that mints an
    installed content-read context and holds that the access core refuses it
    ([access grants](#access-grants)): the whole package passed with the claim
    checked (`conformance: claimed and ran [core installations access]`),
    failed 0, and the same three subtests skipped by the suite. The
    owner-alone leg of H11 is still **not proven** here. 281 s.
  - Same pin, same day, with migration 86 (a team membership row moves the
    person's revision alone) and the team cases beyond the suite that hold it
    ([teams](#teams-and-teams-fed-by-identity-provider-groups)): the whole
    package passed with the claim checked (`conformance: claimed and ran [core
    installations access]`): 247 cases one level under the suite test, 605
    subtests at every depth, failed 0, and the same three subtests skipped by
    the suite. The owner-alone leg of H11 is still **not proven** here. 302 s.
- The core's store contract (`authority-core/go/storetest`) runs against this
  Postgres store in `pkg/infra/postgres_authority_core_test.go`.
- The core's own decisions are unit tested in `codefly-dev/authority`.

## Solutions are installed; every module is installed by composition

A **target** is anything delivered with a paired declaration: a module or a
solution. Only a **solution** is installed by an administrator's review:
`ListOffers` lists the solutions; `ReviewSolutionInstall` reviews one (the
core's `ReviewOffer`, with `roles_declared`, `page`, `closure`,
`optional_edges` and each role's `reach`, and the host's walk of its supporting
modules, which must name the modules the core's closure names);
`InstallReviewedSolution` installs it through the core's `Install`, carrying
the review's `reach_digest` unchanged, whose install step converges the
closure (every module installed or reused) and runs its setup job; the record
is the core's (`authority_core_installations`, with the principal the core gave
it); roles are granted with `GrantRole`, first by the install itself (below);
health and entitlement are read from that one record.

Every **module**, with or without roles, page or not, is installed by
composition in every organization: accounts' own record
(`public.installations`, kind `module`), which the core reads live
(`HostInstallsModules`). Under `HostInstallsModules` the core leaves that to
the host, so the host does it (`InstallComposedModules`): on every delivery
pass and at start (`KeepAuthorityCoreCurrent`), for every organization and
every composed module it does not hold yet, and for a new organization when it
is created. Each is made through the module install path by
`installByComposition`, recorded as the system's (`installation.created`
with actor type `system` and `"by": "composition"`; the store's administrator
fence is lifted for this one entry point alone, `ByComposition`), holding no
standing authority (a declaration selecting none or nothing, a module page
included), its consent scope the envelope's. Every installation names an
owner of record (a NOT NULL column), so the organization's owner names it
while they are a current administrator, or else its first current
administrator. A module whose declaration selects a standing role is refused
by name: the module install path takes none (a module page declares
`installation_role: none`, and a module without a page declares no role), so
the pass reports it and installs nothing. What is installed already, pending
or active, is never installed again. A person never uninstalls a module
(`UninstallSolution` refuses, as the core's `Uninstall` does); only its
delivered withdrawal revokes its installations. Supporting module
administration is a read-only view of these installations: no Install,
Uninstall, Update or team grant on a module row.

Deploy notes (Blue, checked 2026-11-08): Blue has a committed module envelope
(revision 11), so composition installs carry the envelope's scope there; and
Blue has no non-revoked installation of a module with a principal in the
core's records (a module page installed through the retired review path), so
nothing is stranded by the change. The core
refuses a module declaring no role at `ReviewOffer`, `Review` and `Install`
(`NotFound`, "a module is installed by composition"), and refuses to install a
module page by hand the same way. A **module page** (a module declaring a page
and roles) holds no standing authority (`installation_role: none`; the module
install path refuses any other, `modulePageHoldsNothing`), and its roles
decide who may use it through grants on that composition installation. A
module page that declares none is gated the same way, by the standard
`admin` and `user` the core derives from what it serves
(`decide.StandardRoles`, at delivery): a page that drops its declared roles
keeps every grant whose role is derived again, and a page whose members
reached it through their organization roles becomes role-gated on its next
delivery, held by nobody until an administrator grants or seats the derived
roles. It arrives with no access, and an administrator sets it up in one act
(`SetUpModulePage`, the same assignment an install makes, below), with no
install. Its installation is **held at an approved reach exactly as a
solution's is**: the core takes composition's consent receipt on it
(`ConsentReceipt.operation_id` `composition`, journaled
`installation.reach_adopted` with `held_by: composition`) at the reach the
page has when it is composed, or, for a record that holds none yet, when
accounts starts and on the pass (or the organization's creation) that
installed it (`AdoptLegacyReach`, under `KeepAuthorityCoreCurrent`; a pass
that installed nothing does not run it, so what boot left unadopted is
journalled once per start, not once per pass); the
receipt is accounts' own record's, kept beside the revision the core raises
(`authority_core_module_revisions.consent`, migration 77). A delivery, of
the page or of a module it reaches, that widens what one of its roles reaches
leaves the installation on that receipt, active, every grant kept at the
approved reach, with `upgrade_available` on the installation read and
`installation.upgrade_available` naming what widened; **no grant is revoked
and none is widened** (Blue, 2026-11-11: the Directory page's generations 9
and 10 would have left its three teams working at generation 8's reach). The
upgrade is approved as a solution's is, `ReviewSolutionInstall` then
`InstallReviewedSolution` on the same installation (the admin "Review
update" action on `/admin/solutions` and `/admin/modules`, and the
installation's own page), by an organization administrator; the core also
admits a holder of the page's `admin` role on that installation through
the host interface's `Review` and `Install`, which this host still gates on
an organization administrator. The approved upgrade records that
administrator's operation as the receipt and leaves the installer none, so
`SetUpModulePage` knows the composition installation by its installer alone
(none), never by its receipt; an exact resend of the approved review is
answered the installation, as the core replays it.
`ListAvailableSolutions` names a module page's roles
(`AvailableSolution.roles`), so the frontend lists it beside the solutions as a
"Set up access" entry and never offers to install it. A module that gains or
loses roles keeps its installations as they are; the earlier refusals of a
delivery that made a module role-gated, and the readiness condition of a
module "installed by name", are gone with the chosen path. Entitlement
(navigation) is the core's `HeldInstallations`: a solution's healthy record,
or a module page's active composition installation, held by a grant.

**The closure is the core's.** What a review lists as required, and what the
install converges, is `decide.Closure`: every module the target reaches through
its bindings and its required edge dependencies, transitively, roles or not.
A solution reached is chosen by its own review: wherever it is reached, the
host's walker (`SolutionInstallationDependencies`) neither lists it nor walks
through it, exactly as the core does. Optional edges are shown, never
installed. `TestTheWalkersClosureIsTheCoresClosure` holds the walker to
`decide.Closure`; the conformance harness installs a solution reaching a module
page, which installs the page with the closure and a second solution reuses it.

**Consent covers reach.** The review's approval names `reach_digest`, the
digest of what each role reaches directly and transitively (`decide.Reach`);
the host carries it unchanged from `ReviewSolutionInstall` to the core's
`Install`, and the host interface's `Install` refuses a changed one
(`INSTALLATION_APPROVAL_REACH_CHANGED`). The consent receipt keeps the approved
reach (`ConsentReceipt.ReachDigest`, `Reach`, the core encoder's text) inside
the consent record (`authority_core_installations.consent`, JSON): no column
or migration, and `TestAnApprovedReachReadsBackAsTheCoresEncoderWroteIt` holds
the text to the encoder byte for byte. `upgrade_available` is the core's
`Service.UpgradeAvailable` on every read (a delivery of any module that widens
what a role reaches offers the update; holders keep the approved reach). At
start the host has the core adopt, once, the reach of a consent recorded before
reach was kept (`AdoptLegacyReach`, journalled `installation.reach_adopted`);
until then the core holds it to that same reach.
`unreached` is the core's `Service.Unreached` on the same read: what the
target's roles name through one of its bindings (a role scope's `through`,
carried in `RoleV1.through`) that the composition does not reach now. A
delivery of a module such a reach walks through is never refused for it; the
core journals `installation.reach_unreached` and, once a later delivery reaches
it again, `installation.reach_restored` (audited as
`saas.authority.installation_reach_unreached` / `_restored`), and the reach
re-converges asking the administrator nothing new. A kind a module declares
shared (`AuthorityManifestV1.shared_kinds`) is issued unselected through a
solution.

**Install assigns access.** `InstallReviewedSolution` is an administrator's
install and assigns who holds the target's declared roles, since access is
only by grant: each role goes to the team `role_teams` names for it, which
must be a team of the organization, or else to the organization's team of the
conventional name `<target>-<role>`: the team of that name (lower case,
matched case-insensitively), or the root team holding its slug as its path
(teams are unique by path, so "Target Viewer" is that team too), created
through `CreateTeam` when absent. The installing person joins the teams of the
roles named in `installer_roles` and no other, and no other team's members
change. Everything requested is checked before the core records the attempt,
and what is checked is recorded on the installation's plan
(`SolutionInstallationPlan.Access`): the teams named and the conventional
names, never a team created ahead. Nothing is created, granted or joined until
the installation is active, so an install refused or left pending leaves no
team; the call that activates it applies it: the install itself, the same
review sent again, or `RetryInstallation`. Each role's team is resolved then
(a named team since deleted falls back to the conventional one, and the answer
says so), every role is granted to its team, then the installer joins the
ticked teams. Every step is check-before-write (a member already is not added
again, a grant held is not granted or journalled again), so a resumed install
applies the recorded assignment once, never the one a replay names. A role
whose team, grant or membership fails is reported in the answer's
`Installation.access_problems` and the other roles are applied all the same:
the installation is active, and Set up grants the rest. An upgrade of an active
installation assigns nothing; its teams and grants stand. An uninstall ends the
installation's grants and keeps the teams, which are the organization's. The
fixture's installations and the host interface's `Install` assign none and
grant through the same check-before-grant (`GrantInstallationRoles`). An
install pending when this was deployed recorded the teams it created then and
applies them; one recorded before access was assigned at all activates with no
grants, and Set up grants its roles by hand. The
store-backed proofs are the `testInstallAssignsAccess` cases of the
conformance harness (`pkg/adapters/install_access_conformance_test.go`).

**Check first, then resume.** `InstallReviewedSolution` holds every supporting
module the review installs fresh to the predicates `InstallSolution` holds it
to (`checkInstallable`: the agent's release coordinates, the catalogue target,
the registry entry and its generation, the delivered declaration, the scope,
the audiences) before the core records anything: the first refusal refuses the
whole install, with no pending installation and no module installed. The store's
own fences (the administrator, the generation lock, the revision compare) still
decide in each module's write, so a convergence can still stop part-way (a
store failure, a race). The pending installation then keeps its original
review, and either the same review sent again (the original operation's
replay) or `RetryInstallation` resumes it: each module an earlier attempt
installed is installed again under the same operation, which the store replays
from its receipt (same installation, same revision), and the rest are
installed; the installation activates on the original consent. A fresh review
meanwhile reads the modules already installed as reused and may supersede the
pending attempt.

**Consent follows the release line.** The core records on each consent the
generation and offer digest it approved and keeps the declaration approved
per generation and offer digest (`authority_core_approved_modules`). A
generation the core holds is read again at every start from the inbox's
verified record of it (`ReconcileHeldDeliveries`): a host that learned a
declaration field reads the same delivery as another declaration, which the
core takes as a re-read of that generation, proven by the digest of its signed
documents, and holds like a redelivery, never as a new generation. A redelivery whose
reviewed surface asks nothing new re-converges the consent: the installation
stays active, its approved generation advances, its revision moves, every
grant is kept (grants of a role the new declaration drops end with the
consent). A redelivery asking more leaves the installation on its consent,
active and healthy, with `upgrade_available` on the installation read; its
holders hold what the approved generation granted, and every installation
read lists those roles (`installationToWire` over the core's own rule,
`authority.ApprovedDeclaration`), until an administrator reviews the target again and installs the reviewed release on the same
installation (`InstallReviewedSolution` with a fresh review: the core's
upgrade, its step converging the closure of the new review, its grants kept).
A module page's installation is held and upgraded the same way (above); its
upgrade runs the closure-converging step and no setup job.
A solution's write that records an upgrade is fenced as an activation is, but
for the setup job: the delivered target and every supporting module the step
converged are read and locked again in that transaction and held to the
witnesses the step recorded, so a supporting module uninstalled in between
refuses the upgrade (`INSTALLATION_PREREQUISITES_CHANGED`) and the
installation stays on its consent. A module page's upgrade is not fenced so:
its record is the host's own composition installation, which the core only
raises (its revision, what it owns, the receipt that holds it), and that
write holds nothing to the witnesses its step recorded.
`CanonicalSolutionSummaries` reads health from that record: active, its target
still delivered under the consent's principal, and the consent naming a
generation the delivered one stands on; the host compares no generation of
its own. Migration 68 fills the approved generation and digest of every
earlier consent from the host's own reviewed approval, and writes the
approved declaration only where that generation is still the delivered one
(the module's current declaration is the approved one only then). A consent
that approved an older generation reads as `upgrade_available`, and its
declaration is rebuilt at boot and on every delivery pass
(`keepApprovedDeclarations`, `pkg/business/authority_core_approved.go`): from
the delivery inbox's signed carrier and authority document for the target's
binding at that generation, verified again with the pinned keys as delivery
verifies them, from the binding's own ownership domain, and composed as a
delivery composes it. It is written only when its offer digest, as the store
answers it, is the one every consent naming that generation recorded. Where
the inbox holds no document for that generation, the documents do not
verify, or any consent recorded another digest, nothing is written and one
line is logged per installation naming it, the generation and why; the core
then refuses issuance through the installation by name until an
administrator reviews and installs the delivered release on it, and a later
pass writes what has since become available. The core holds itself to the
same: it refuses a kept declaration whose digest is not the consent's, and a
kept declaration is never replaced (the store refuses a different one at the
same generation). The store-backed proofs are
`TestRedeliveryKeepsSolutionEntitled` and
`TestMigration68FillsOnlyTheDeclarationACurrentConsentApproved` (`pkg/infra`)
and `TestADeliveryPassKeepsTheDeclarationAnOlderConsentApproved`,
`TestAnApprovedDeclarationIsRebuiltOnlyFromDocumentsThatVerify`,
`TestAnApprovedDeclarationIsWrittenOnceItsDocumentsArrive` and
`TestAnApprovedDeclarationIsWrittenOnlyWhenEveryConsentApprovedIt`
(`pkg/business`).

**Setup is per installation, not per release.** A solution's install
endpoint is called when its installation is set up: the first install, and an
explicit retry of that same pending attempt. An upgrade in place converges the
closure of the new review and does not call it again; the durable setup job
and its receiver are fenced to the pending attempt the row records, and an
upgrade leaves the row active. A release that needs its own state moved (a
schema or data migration) delivers that through its own runtime when the
release starts, never through the install step, which a release cannot count
on seeing.

Not yet: the gateway's `/_browser` path, which issues through the core, was not
exercised in a composed run for this change. The host's seal resolves a module
page's installation as any module's.

## Not yet

The solution entitlement projection now reads the shared core's
`HeldInstallations` decision. It pairs each active, explicitly held installation
with the applied host target only when the signed principal and generation
agree. The catalogue contributes identity, not permission: an installation's
machine role and accountable owner do not implicitly grant a person access.
Modules retain their existing scope-root admission. A canonical solution carries
its shared installation ID and no invented legacy scope-node ID.

Canonical solution setup uses the existing installation-step outbox. The host
keeps its reviewed release/target pairing and prerequisite witnesses beside the
canonical consent receipt; it writes no second solution installation. Enqueue
and the receipt's job link commit together. A lease-bound setup credential is
issued through the shared owner implementation and carries only installation
setup authority. The receiver body is exactly `installation_id`,
`organization_id`, and `revision`, without scope grants or persisted tokens.

A successful queue job does not activate the installation. Core's final
serializable write checks the same receipt and revision, the exact succeeded
job, and locked module consent and durable delivery rows before writing active.
Failure stays pending. An explicit retry preserves the original requested role,
owner, approval and operation identity; core rechecks them before a dead-letter
job may be replayed. A different administrator reviews afresh rather than
impersonating the original approver. Uninstall calls core and leaves supporting
module installations intact.

The host's installation listings and point reads project canonical solution
records alongside existing module records. Canonical solutions have no legacy
scope root or team-exposure grants; their person/team roles remain the shared
installation service's. The database encoder retains the owner's explicit
installation selector and dependency declarations verbatim. Ordinary issuance
and gateway entitlement checks continue to refuse pending installations.

Source tests are not deployment qualification. The complete review form,
dependency convergence, generated signed-carrier fields, SQL activation barrier
and actual queue-to-receiver journey must be qualified together before delivery.

- Accounts product `UninstallSolution` dispatches the core's records (a
  solution's) to shared core `Uninstall`. It never removes
  supporting module installations. A supporting module's uninstall remains
  the existing Accounts lifecycle, read live by core.
- A workspace fixture row for a solution is installed as an administrator
  installs it: the row's owner reviews it and installs that review
  (`ReviewSolutionInstallAs`, `InstallReviewedSolutionAs`; the row's role is
  the installation role only where the declaration selects none), which
  converges its closure; then the owner holds the `admin` role and each
  declared team the row's role. A row for a module page is installed by
  composition, once, and set up the same way: the owner holds the `admin`
  role and each declared team the row's role on its composition installation. A pending attempt of the owner's resumes from its review while that
  review is current (the target's generation and delivery digest, and every
  supporting module's, unchanged); once a delivery moved past it, the owner's
  fresh review supersedes the attempt. An active installation is left as it
  is and only the grants it does not hold are granted, so a restart's pass
  writes and journals nothing. A row for a roleless module is installed by
  name. Rows converge in any order. A module's
  installation is recorded once, in accounts' records, which the core reads.
- The hop's per-instance pin and its registration proofs are kept in
  Postgres, shared across replicas; the instance is the pod the reviewed
  credential names.
- A narrowing of accounts' own RBAC (removing a team member, revoking a scope
  grant) runs on the control plane with an explicit organisation predicate at
  each statement, as it did under the former witness; returning the
  organisation-only ones to the tenant transaction is open.

### Durable client metadata at Authority 7954

Accounts persists the complete client contract introduced at owner revision
7954a627c818 and selects its deadline correction f82a98e093ef. It preserves every
`Client` record field and client delegation field in the existing control-plane store
(migration 63). A disabled client still reads as its stored record; core owns the
refusal. Missing records wrap the owner not-found error, while SQL failures remain
errors. Client replacement and delegation writes share the existing transaction
and rollback rules. This adds no public registration or OAuth endpoint.

This owner revision bounds newly issued module-delegated capabilities by the
remaining delegation lifetime. Previously issued tokens retain their signed
expiry and verifier tolerance; the earlier 39369 lifetime evidence applies only
to that revision. Accounts adds no local token-expiry enforcement. Migration 63
must precede this adapter, and older adapters must not handle client-bearing
state. Downgrading migration 63 discards client metadata and is not a safe
behavior-preserving rollback after clients have been used.
## Declared module machine authority

A paired module declaration selecting `installation_role: none` records ordinary
module installation consent and lifecycle without an agent standing grant. The
host does not create an empty role or choose an organization role. The durable
`no_standing_authority` consent marker is immutable; the store checks the current
paired declaration under delivery locks before accepting it. A caller-supplied
role is refused. Existing explicit-role module installations retain their path.

A paired declaration that selects no installation role and declares no role at
all (a manifest written before the declaration existed) leaves the host nothing
to select, so an install that names no caller role, a solution review's above
all, installs it the same way: ordinary consent, no standing grant, the review
entry saying `none` for a fresh install (a reused installation keeps what it
holds). A caller's explicit role keeps the explicit-role path. A declaration
that names roles but selects none of them is still refused: the host never
chooses among a module's roles. Migration 67 teaches the store's own check of
the current paired declaration (`lock_module_no_standing_declaration`) the same
rule, under the same delivery locks; the managed-database qualification is what
proves its ownership idiom applies as the managed principal, since a local
superuser install cannot.

The standing-role read returns empty role fields with the installation revision
for this selection. Health does not diagnose its deliberately absent grant as
missing. Team exposure must name a person/team role explicitly; installation
does not grant anyone access. Named module installation-role declarations are
currently refused as unsupported instead of mapped to a same-named organization
role. Generated declaration carriage and SQL qualification must precede deployment
of this path in a delivered host.

The canonical solution activation transaction also reconstructs the dependency
set from its locked paired declaration and the whole delivered catalogue. Binding
audiences and edge dependencies resolve by exact signed principal, and the set
closes over what each supporting module itself reaches: a solution that binds
documents installs the model documents embeds with, under the presence of the
path that reached it (a path through an optional module requires nothing). A
module's declaration is fleet-wide while a host's catalogue is a subset of it,
so a supporting module's binding onto an audience the host has not delivered is
shown absent and never refused, as the core tolerates it at issuance; a module's
required edge keeps its declared presence and refuses undelivered. A module
reaching a solution, or a target that is not a supporting module, contributes
nothing; a solution installs on its own review. A refusal names the module the
solution reached it through. The host UUID projection
is compared separately; aliases, binding keys and release strings are not identity
fallbacks. Omitted required modules, duplicate witnesses, unrelated additions or
changed generations refuse activation. Ordered edge declarations are retained;
presentation sorting never alters them. Per-module receipt operation, intent and
revision are retained beside scope, standing selection and delivery witnesses.
The combined review checks delivered incoming access compatibility and converges
separate module consent before setup. The final transaction reconstructs the
required union again; a callback-only check cannot fence concurrent revocation.

### Combined reviewed installation API

An organization administrator calls `ReviewSolutionInstall` with the catalogue
target UUID, then sends its unchanged `ReviewedSolutionInstall` to
`InstallReviewedSolution`. The review resolves signed principals through the
existing catalogue to host targets/bindings, pairs exact releases and delivery
digests, and retains the shared solution approval plus individual module
approvals. The host derives identity and declared machine authority; it never
selects an organization administrator role. Optional presence edges create no
consent. A required module without a supported authority declaration refuses
by principal. Existing sufficient module consent is reused without revision or
receipt changes. Named module selector support remains explicitly unavailable.

Incoming invoke, lookup and headless compatibility is checked separately through
shared `decide.ScopesFor`, `decide.Served` and `scope.Attenuates`, against the exact
reviewed module. Empty requirements add nothing. Module consent separately gates
active installation and its outbound bindings; target compatibility does not
grant a person or machine access. The final transaction reconstructs and checks
the same graph and locks the durable prerequisite witnesses.

A pending canonical record retains the original review before dependency work.
Retry resubmits that review or uses `RetryInstallation`; current-person
authorization remains mandatory. A setup ACK after the request's bounded wait
is exposed as awaiting continuation, never activated by a queue worker. Fresh
reads expose queued, running, retrying, refused, canceled and acknowledged setup
outcomes from only the exact linked job. Only explicitly public bounded receiver
refusals are shown; transport diagnostics stay private.

Legacy product solution writes refuse on a configured canonical host. Legacy
records remain visible as requiring fresh canonical review; their human grants
are not copied. Existing module installation and revocation records retain their
owner path. Source tests and generated routes are not queue/receiver, SQL or
deployment qualification; see the delivery receipt for actual executed gates.


The REST entry points are `POST /v1/solution-installations/review` with
`{"orgId":"<organization UUID>","targetId":"<catalogue target UUID>"}`, then
`POST /v1/solution-installations` with
`{"orgId":"<same organization UUID>","review":<the complete returned review>}`.
These use the current authenticated administrator. Preserve the returned review
for retries; regenerate it only when intentionally requesting new consent. A new
valid approval can supersede a pending operation with a new canonical revision;
an old acknowledgement cannot activate that revision. An active replay does not
enqueue setup or renew supporting module consent.

Use the existing `OfferService.ReviewOffer` projection to present the solution's
roles, operations and permission ceiling. Match its approval target, generation,
revision and digest to the combined review before presenting consent; an
unmatched projection requires a fresh review. The module consent `scope` is the
existing owner's serialized input, not a replacement UI permission language.
Person/team role assignment remains a separate explicit operation.

The native SQL gate `TestCanonicalSolutionActivationFencesAcknowledgedPrerequisites`
checks the final transaction after ACK against module revoke/redelivery and
solution revoke, plus durable failure/retry/cancellation and wrong-attempt read
projection. `TestCanonicalCombinedInstallQueueThroughRuntime` additionally
builds a receiver on the maintained solution runtime
(`code/pkg/adapters/testdata/install-receiver`, a module of its own that pins
the runtime; `INSTALL_RECEIVER_BINARY` names one built elsewhere instead) and
drives the combined review/install through real SQL, private HTTP claim/finish,
Accounts Check and the runtime's `Serve` receiver. It covers refusal/recovery,
retry, four supporting modules reused on the installations composition holds
for them, late ACK awaiting current-person continuation, active replay,
postactivation setup refusal, a person's refused uninstall of a module, a
review outdated by a module's redelivery and shared-module preservation across
a new release. Its HTTP sender uses the gateway wire contract; deployed
gateway/browser verification is separate. It runs with the package's tests and
fails on authority-core v0.5.0, whose install-step verification holds no key
for a host that supplies typed verification keys (the test's comment has the
line).

The existing shared single-target `Install` entry uses the same durable plan,
queue and activation fence. It preserves the original caller, organization,
role, owner and full approval, including empty inputs. It may reuse supporting
module consent but cannot approve a new module; that requires the combined
review. An absent solution selector retains the shared API's explicitly supplied
legacy role. Changed inputs on the same operation refuse, active retries enqueue
nothing, and fresh approval may supersede pending work. Fixture convergence
does not use this adapter: its declared administrator reviews and installs the
combined review (above); it does not impersonate a non-administrator or call
`InstallAsHost` to bypass the reviewed plan. The shared host conformance suite
covers this adapter.

`TestIntegration_Gateway_CombinedInstallationAuthentication` executes real login,
key verification, gateway routing and Accounts handlers for both REST and Connect
entry points: missing/invalid sessions refuse, members cannot install, and an
administrator reaches the reviewed-target/actor checks. This is local gateway
qualification; deployed browser confirmation remains separate. The ordinary
combined review UI remains a required consumer of the API above. The API docs
viewer is not a qualified manual route until its served specification and
current-session transport are available.

A combined review reads the supporting module installation history, including
revoked rows, and binds its latest revision into a fresh module approval. The
existing module installer alone creates the replacement installation and agent;
it never revives a revoked principal. A concurrent module lifecycle change
invalidates the review. Repeating the original successful request preserves its
receipt, and a newly delivered release still requires its own current review.
