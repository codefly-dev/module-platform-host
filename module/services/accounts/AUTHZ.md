# Authorization — scope nodes, kinds, and data boundaries

This is the prose companion to the generated [`AUTHZ_MATRIX.md`](./AUTHZ_MATRIX.md)
(the RPC → policy projection). It records the conventions the generated
artifacts cannot: what the scope tree's node **kinds** mean, and how data below
the tenant is named and bound.

## The scope tree (RFC-0001 / ADR-0002)

`scope_nodes` (migration 98) is the org's hierarchical scope registry: one
row per node, a dotted `ltree` path per org, `kind` and `label` as free text,
and — for a **placed record** — a `(resource_type, resource_id)` pair that binds
the node to a real product row. Grants (`scope_grants`) attach a role to a
subject at a node and inherit to the whole subtree; per-record shares
(`record_shares`) attach a role to a subject on a single placed record.

`kind` is stored verbatim and the enforcement path never branches on it — the
authorization decision reads only paths, grants, shares, and role permissions.
Kinds are therefore **conventions for humans and tooling**, not an enforced
enum.

## Who may place a record

The access oracles resolve a record's scope from its own node, so a record is
reachable only once it is **placed** — registered with its `(resource_type,
resource_id)`. Two callers may place one, under different bounds:

| Caller | RPC | Bound |
| ------ | --- | ----- |
| Org administrator | `PermissionService.RegisterScopeNode` | the caller's tenant; any resource type |
| Composed module | `ModuleCapabilitiesService.PlaceRecord` | its bound tenant, and only the resource types its own principal grant declares |

The module bound is the `resources` list of its module registry entry — the same
declaration that says which content this host will authorize reads of, so a
module's placement authority and its read authority cannot drift apart. A module
that declares no resources places nothing: the surface fails closed on an absent
composition rather than inventing an authority for it.

Placement is idempotent on the record — re-placing it at the same path returns
the same node, which is what the module surface's at-least-once contract needs.
Re-pointing it at a **different** path is refused. A record resolves through
exactly one node, so moving it rewrites who can reach it; that is an
authorization change, and no surface performs it today.

## Data boundary = scope node

The data boundary *below the tenant* is not a new container table; it is a scope
node. Two kinds carry a reserved meaning (constants
`business.ScopeNodeKind{Solution,Collection}`):

| Kind         | Meaning |
| ------------ | ------- |
| `solution`   | One node per solution install, a child of the org root. |
| `collection` | A data container a solution creates under its solution node — the **data boundary** that content (datasources, documents) is bound to and that grants are placed against. |

Everything else stays product-defined (`space`, `customer`, `record`, …).

Because a boundary is an ordinary scope node, "share this collection with team
B" is an ordinary `GrantScope(team B, <collection path>, role)` — the boundary
is grantable, which a free-text collection string never was.

### Datasources bind to a boundary

`datasource_sources.boundary_node_id` (migration 111) references the
`collection` node a source's pulled Entries land in, replacing the old free-text
`target_collection`. `AddSource` / `AddGitHubSource` take either an existing
`boundary_node_id` or a `collection_label` that mints a new `collection` node.
Every ingest job carries that node id as the `datasource.boundary_id` attribute;
a source with no resolvable boundary is rejected at enqueue, so nothing
downstream ever writes into an unnamed, ungrantable boundary.

Until installation identity (#474) lands there is no org-root/solution node to
parent under, so a minted `collection` node is registered as a **root**; it will
be reparented under the org's solution node when that identity exists.

`UpdateSource` changes what an already-connected source fetches — its branch and
its path and file-type filters — under the same `org_admin` tenancy and the same
organization resource binding as `AddSource`. It deliberately cannot move the
boundary: the collection a source writes into is what grants reach, so re-aiming
one in place would replace a granted collection's contents without any grant
changing. The repository and the credential are out of reach for the same
reason — one is the source's identity, the other rebinds whose authority its
syncs run under (a reconnect, through `SyncSource`).

### A source a solution connects is governed by the scope the solution declares

A connect may tie its source to one installation of a role-gated target (a
solution, or a module page declaring roles) with `governance`
(`SourceGovernance`: the installation id and one scope). The scope must be one
the target's **approved** declaration names as governing its sources — its
module contract's `source_governance`, carried on core's signed manifest and
approved by an administrator with the rest of the offer (a redelivery that
adds or moves one waits for that approval). It is always one of the target's
own kinds, never one reached through a binding. A target declaring none
governs no source: its sources stay the organization administrators'. The
host never infers the scope from the roles' shape and adds no permission of
its own. Every decision asks the shared authority core, never a second rule:
the host has the core issue the caller that scope at the installation
(`IssueForPerson`, the token discarded), exactly as the core would for the
target's page.

The source-changing methods declare `org_member`, and the handler decides the
rest before anything is written:

- **An organization's own source** (no `governance`, or one whose installation
  was uninstalled, or an id that is not there): an organization
  administrator, as before. A member is refused.
- **A governed source** — connect (`AddSource`, `AddGitHubSource`) and change
  (`UpdateSource`, `SyncSource` including a reconnect, `DeleteSource`,
  `DeclareSourceOperations`, `DelegateSourceTriggers`, and
  `BeginDatasourceAccountLink` naming it): any member the core issues the
  governing scope at the installation, whether or not they administer the
  organization. Anyone it does not issue, an organization administrator
  included, is refused by name with the core's reason. A connect also
  requires the installation to be active. A member who does not administer
  the organization brings a credential of their own: the organization's
  GitHub App is never attached by one, and `MigrateGitHubSourceToApp` takes an
  organization administrator who is also issued the governing scope.
- **Where a governed source writes**: only into its installation's own
  collections — a node a source the same installation governs already writes
  into, or a label that reuses one of those or mints a new one. Naming any
  other node of the organization is refused, and a label another collection of
  the organization bears mints the installation's own.
- **Read** (`ListSources`, `GetSource`, `GetSourceSync`): a governed source is
  read by the holders of any role on the installation (the core's
  `HeldInstallations`); anyone else does not list it and is refused a point
  read. An organization's own source is read as before (`GetSourceSync`
  stays its administrators').

The tie is written with the row and never moves (migration 70).

Who *triggered* a source's sync is not a datasource field. `ListSources` and
`GetSource` project `Datasource` to any org member under no declared permission,
while `SyncSource` is org-admin only and reading its actor goes through
`QueryAuditLog`'s `audit:read` gate — so a `last_synced_by` column would route
audit-classified provenance around that gate, and would flatten the impersonation
chain the audit row keeps. The audit trail is the record; see
[ADR 0008](../../docs/adr/0008-datasource-sync-actor-provenance.md).

## Listing what a subject may see

`PermissionService.ListAccessibleScopes(subject, kind, resource_type, action)`
(`EXPOSURE_INTERNAL`) is the Zanzibar "ListObjects" companion to `CheckAccess`:
it returns the scope nodes a subject may act on, so a module can pre-filter
`boundary_id IN (…)` before loading content. It resolves through the same
grant + share union as `CheckAccess` — a node is returned exactly when
`CheckAccess` would allow the same `(resource_type, action)` on it — so the two
never disagree.

## No role reads without a grant

Every read is explicit. A platform role (`super_admin`, `support`, `billing`)
reads no collection and no record through these oracles, and neither does an
organization owner or administrator: only a live scope grant or record share the subject holds (or its
team holds) confers a read. This holds in every layered-access read oracle, all
in `pkg/infra/postgres_layered_access.go` and `postgres_readable_sources.go`:
`CheckAccess`, `ListAccessibleScopes` / `ListMyAccessibleScopes`, the point and
candidate checks behind them, the module-facing `ListReadableSourceCollections`
and `CheckWorkContextRecordAccess`, and the Work Context mint's content-read
standing. So the host UI, a module acting for a viewer and the notification
fan-out give one answer.

There used to be a `super_admin` read of every scope node in any organization,
with `basis: ACCESS_BASIS_PLATFORM_ADMINISTRATOR`. It is removed: it let a role
reach data it was never granted, and it hid a broken grant path because every
journey run as that administrator passed on the bypass. A platform operator who
legitimately needs to read an organization's data is given a scope grant by that
organization, which is visible in its audit trail and ends when it is revoked.
`ACCESS_BASIS_PLATFORM_ADMINISTRATOR` stays in the contract only so old clients
decode; nothing returns it.

Refusals say why: `CheckAccess` answers `no scope grant or record share`.

## Explicit installed content-read delegation

An envelope operation binding marked `delegation_mode: content_read` separates
module execution authority from a person's source visibility. The host accepts
only a human root without actor hops, authenticated independently from the
calling module. Core creates a child with that module's actual service actor.
The exact binding records both modules' installation/presence lifetime and the
envelope revision. Every content read revalidates that lifetime before using
the owner's existing collection grants or shares.
The module actor contributes no personal grants; it also does not remove the
human's valid visibility by being treated as a second collection reader.
The actor hop is journaled before the child is returned; an append failure
refuses issuance through the existing actor-chain journal.

StartTask may admit an unscoped foreign read carried by a current marked binding
when the human has existing content-read standing. This never admits content
writes, model inference, host permissions or an absent target declaration.
The child is terminal: renewal, further exchange, actor/source-delegated
parents and source references are refused. Optional bounded lookup uses the
same child path. Ordinary operation, proof, Model and source-delegation paths
keep their prior subject intersection and credential shape.

The host retains the explicit mode through manifest/envelope intersection.
Missing target authority is a refusal or outage, never an ordinary fallback.
A mode change on an existing binding is a narrowing written as a new envelope
revision; it applies directly, like every narrowing.
See [Work Contexts](../../WORK_CONTEXTS.md#installed-delegated-audience-exchange)
for the envelope field, terminal-lifetime rules and full exchange contract.

The access interface (`codefly.dev/access`) decides a child of this class the
same way: the Work Context service that minted it verifies it and resolves its
binding live, and the shared access core holds the resource to the person
alone, by a grant to them or a team of theirs, or by the owner the serving
module attests. The installed module is no subject of that decision
([HOST_INTERFACE.md](./HOST_INTERFACE.md#access-grants)).

`delegation_mode: module_actor` issues the same terminal child for invoke
scopes the audience serves, addressed to a module, a `solution:` audience or
the host's source operations for named sources, so the callee sees the
installed module acting for the person. The person's own grants still decide
every scope; the module's hop adds none, and its binding commits to both
installations' lifetimes where the audience has one.

## A read grant is standing to mint a content read

A module reading content for a viewer presents that viewer's Work Context,
carrying an **unscoped** `read` of the content's permission resource type. The
capability is not organization-wide authority over the content: every read
still resolves node by node through the oracles above (the readable-source
projection, the exact-record check), intersected over the owner and every
ordinary delegated actor. So the mint admits that one permission on the same bases those oracles
accept — an organization-level role as before, **or** a live scope grant (the
owner's or a team's) or a live record share on at
least one node. Without this a member granted read on one collection could see
"Read" on it and still be refused every read, because the mint demanded an
organization-wide role no collection grant confers.

Every basis is bound to a real node, because the standing admitted here has to
be standing those oracles would honour. A grant gets that bound from
`GrantScope`, which refuses a `scope_path` that is not a registered node. A
share does not — `ShareRecord` writes `resource_id` verbatim, so a share may
name a record that was never placed — so the share arm joins `scope_nodes` on
the same `(resource_type, resource_id)` correspondence the share branches of
`accessibleScopesQuery` and `ListReadableSourcesPage` already apply. A share
naming nothing authorizes no read, and must therefore confer no standing to
ask for one.

It is narrow on every other axis (`workContextPermissionAllowed`, flagged by
the adapters' `markContentReads`):

- **Declared content only.** Ordinary mint standing uses content declared by
  **the audience this capability is being minted for**, not the composition's
  union. An explicit installed content-read binding supplies the bounded foreign
  read standing described below. That audience is the one module that will ever present the capability
  back, and both module-facing reads already refuse a scope outside its own
  declaration, so the union would seal scopes no consumer can use and let one
  module's declaration decide what another module's capability may carry. A
  host with no declared content widens nothing.
- **A recheck consults no declaration at all** and admits every unscoped read.
  It is the superset of every mint on purpose: a recheck issues nothing, so it
  can admit nothing a mint did not already seal, while a recheck *narrower*
  than the mint that issued a capability reports a live capability as revoked.
  That is not hypothetical — the declaration is the module registry, which
  each replica derives on its own reconcile pass, so two hosts in one fleet
  disagree about it for up to one pass after any change. Keeping the
  registry out of the staleness verdict is what makes a change not read as a
  revocation storm.
- **`read` only, unscoped only.** Any other action, and any resource-scoped
  ask, still needs a role assignment exactly as before.
- **The owner only.** A delegated actor's authority is never widened through
  a node grant.
- **Never a host permission.** `roles` and `audit` are reserved
  (`IsHostSealedScopeResource`): the host reads those off a sealed capability
  to decide how much collection metadata to disclose, rather than authorizing
  them per node, so the per-node justification above does not cover them. A
  composition declaring one as module content fails to parse, and so fails to
  boot.
- **Live — by re-resolution, not by a revision bump.** Revoking or expiring the
  last grant withdraws the standing on the next mint and on every recheck,
  because the branch requires a live grant or share each time it
  is asked. It does **not** move the authorization revision: unlike
  `role_assignments`, `scope_grants` and `record_shares` carry only
  `bump_source_read_revision`, so the sealed `authorization_revision` a
  capability carries is unchanged by a grant being revoked. A consumer that
  re-checks by comparing that revision alone will not see the revocation;
  `CheckAuthorizationRevision` catches it because it re-resolves every
  permission before it compares revisions at all.

## A derived role, and why it is not grantable

`roles.derived_from` marks a role THIS HOST derived and owns, rather than one
anybody authored: its permissions are a solution's declared consumption for ONE
module it reaches, intersected with the role an administrator chose, and it is
granted at that module's authority-root node with
`scope_grants.derived_from_grant_id` naming the grant that caused it
(`business/derived_module_access.go`;
[../../MODULE_INSTALLATION.md](../../MODULE_INSTALLATION.md#a-grant-of-a-solution-carries-the-module-access-it-declares-it-consumes)
carries the argument).

It changes nothing in the decision above: a derived grant is an ordinary
`scope_grants` row and `CheckAccess`, `ListAccessibleScopes` and
`ListAccessibleResourceIDs` resolve it exactly as they resolve any other, so
there is no second answer to "what does this viewer reach".

What is different is that it may be conferred ONLY by the derivation. A derived
role granted at some other node, or organisation-wide, would hand a subject the
module reach of a solution they hold no installation grant on — the property the
derivation exists to deny. So `ListRoles` hides it (no picker offers it),
`GrantScope` refuses it unless the write names a cause, `AssignRole` and
`ShareRecord` refuse it, `UpdateRole` and `DeleteRole` refuse it, `CreateRole`
cannot mint one, and the role catalog importer leaves it alone.

## Deferred

Boundary-level RLS inside module stores (an `app.current_boundaries` GUC) stays
deferred (RFC-0001 resolution 2); the org remains the RLS floor.

## Delegation decision streams

An organization administrator can decide a pending delegation. Only its actor can
receive the token-bearing decision through `WaitForDelegation`. The Connect and
gRPC handlers pass the authenticated principal to the subscription. Both the
initial snapshot and every read after a notification match the organization,
grant ID and actor before exposing a decision. A same-organization grantor
receives an empty stream when subscribing to another actor’s grant.
