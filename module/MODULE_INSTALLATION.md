# Bounded module installation

Accounts offers an opt-in, nonhuman installation endpoint that reuses its
existing `InstallSolution` transaction: one server-issued agent principal, one
solution scope node, one standing role grant and one organization installation.
It does not provision workloads, provider credentials, databases, organization
users, roles, or the separate solution routing/frontend registration.

## Bootstrap and authority

An organization administrator first creates/resolves the organization, its
accountable active human owner and the least-privilege role through existing
Accounts APIs. These are server-issued IDs. The organization administrator
approves a delegation identifying the installer, module revision, role and exact
permission envelope. A platform operator projects that approved policy into
Accounts using the protected configuration delivery system. Policy publication
is an explicit trust-root operation; an ordinary module release declaration
cannot write this projection. This first implementation relies on the
operator's reviewed policy-delivery process to establish the organization's
approval; it does not implement an organization-admin policy publication API.

The installation Job proves which module it is like every module does: with its
pod's projected ServiceAccount token (audience `accounts`). There is no installer
secret — `MODULE_IDENTITY_SECRETS` is deleted (#1056). Declare the identity as a
module principal allowed by the platform super_admin's module envelope, bound
to the approved organization, with the Job's workload (ServiceAccount, namespace,
container); its authority document must approve the build the Job runs, or it
mints nothing. It needs no queues, event namespaces, cross-tenant grant or administrator role.
The existing `ModulePrincipalID(prefix)` derives its system identity. This is
separate from the module's application agent, and needs no agent registration
or human API key to bootstrap itself.

`MODULE_INSTALLER_POLICY_FILE` is the absolute path to the policy projection.
Unset disables the HTTP surface. Invalid policy fails startup; subsequent
missing, malformed or oversized projections fail each request closed. The policy
file is limited to 1 MiB, including whitespace. All replicas must
receive the approved projection. Mount the containing directory, so atomic
projection replacement is visible; a pinned subPath mount will not refresh.

The four installer paths (`token`, `inspect`, `apply`, and `verify` under
`/v1/module-installations/`) are served on the private REST endpoint by one
policy-backed handler, including the dedicated module identity exchange and
per-request delegation checks. Without the installer policy, no installer routes
are added.

Example policy (replace the placeholder UUIDs with API-issued references):

```json
{
  "version": "accounts.module-installation-policy/v1",
  "delegations": [{
    "prefix": "example-installer",
    "organizationId": "11111111-1111-4111-8111-111111111111",
    "moduleId": "acme.example/solution",
    "agentIdentifiers": ["acme.example/solution:1.0.0"],
    "solutionIdentifier": "example-solution",
    "roleId": "22222222-2222-4222-8222-222222222222",
    "rolePermissions": ["documents:read"],
    "allowedAudiences": ["example.api"],
    "allowedScopes": ["documents"],
    "ownerPrincipalId": "33333333-3333-4333-8333-333333333333",
    "expiresAt": "2027-01-01T00:00:00Z"
  }]
}
```

The policy has no wildcard organization, module, revision, permission or empty
unrestricted ceiling. The request cannot supply an owner or change delegation.
Role permissions are the exact `resource:action` strings currently present in
Accounts. The API compares them with both the declaration and policy on every
call. A role changed outside this installation therefore fails reconciliation;
this capability does not make roles immutable against a separately authorized
role administrator.

## Executable HTTP contract

Call Accounts' configured private HTTPS listener, or its REST listener over
the existing trusted TLS/mesh transport. The new paths are opt-in raw HTTP handlers; they do not change the
public ORG_ADMIN RPCs or install a gateway route. The installation Job requires
an explicit network/mesh route to these paths, and must verify the Accounts CA.
The handlers validate their own credentials; neither the shared internal token
nor a cloud workload identity alone authorizes installation.

`POST /v1/module-installations/token`:

`Authorization: Bearer <the Job pod's projected ServiceAccount token>`, and:

```json
{"prefix":"example-installer"}
```

A body naming any other field — a `secret` included — is refused as malformed.
A missing bearer is `401`; a token refused by the API server, another workload's
token, or a pod on an unapproved build is `403`; a host that could not establish
the Job's execution is `503`.

This calls the existing module identity authorization (which binds the token to
the pod's running build) and Work Context signer,
checks that a live delegation exists for that identity and tenant, verifies the
tenant exists, and durably records issuance before returning the capability.
Response fields are `token`, `expiresAt` (RFC3339), `principalId`, and `tenant`.
The token uses the retained Accounts signing key, configured Work Context
issuer, `module-capabilities` audience and existing maximum 15-minute lifetime
(with the existing verifier's clock-skew allowance). Re-exchange after expiry;
do not commit tokens or copy them into long-lived configuration.

There is no stored credential to rotate: the kubelet rotates the projected
token, and the Job re-reads it before each mint. To revoke outstanding
capabilities immediately at the request
boundary, remove the delegation from the projected policy or expire it.
Revocation takes effect on each replica when its projection is updated. An
already authorized transaction may finish; deleting policy is not cancellation
of an in-flight transaction. Narrowing policy also takes effect per request.

`POST /v1/module-installations/inspect`, `/apply`, or `/verify` takes the signed
capability in `X-Codefly-Work-Context` and the same JSON body:

```json
{
  "moduleId": "acme.example/solution",
  "organizationSlug": "example-org",
  "agentIdentifier": "acme.example/solution:1.0.0",
  "solutionIdentifier": "example-solution",
  "roleId": "22222222-2222-4222-8222-222222222222",
  "expectedRolePermissions": ["documents:read"],
  "allowedAudiences": ["example.api"],
  "allowedScopes": ["documents"],
  "displayName": "Example Solution",
  "rootScopeLabel": "Example Solution"
}
```

Accounts resolves `organizationSlug` through its existing organization store,
then compares the persisted ID with both token tenant and delegation. It
checks the current owner's administrative eligibility and role permission
contents before mutation. Inspect returns `state: absent`, `pending`, `failed`,
or `ready` and `changed: false`; apply reports the current state and whether it
created anything. Solution installations are pending until the workload install
step acknowledges. Reapplying observes that run; it never restarts a failed run.
An organization administrator retries failed consent through RetryInstallation.
Verify refuses absent, pending, failed, and incompatible installations. Existing responses
include `organizationId`, `principalId`, `installationId`, `scopeNodeId`, and
`grantId`. Absent responses contain only `organizationId` alongside state and
changed. IDs are always read from the server, including after a lost response.
Only `ready` may carry a verified authority reference. Declaration resolution
uses the same registry binding as InstallSolution; this delegated path grants
only its approved agent ceiling, with empty module-capability consent.

HTTP statuses: 400 invalid shape/unknown fields; 401 missing, expired, wrongly
signed or wrong-audience capability; 403 missing/expired/revoked delegation or
scope mismatch; 409 incompatible existing state, absent verification, missing
approved role or ineligible owner; 503 unavailable policy, issuer, audit or
persistence. Error bodies contain an `error` string and no credential values.
A client must inspect all intended organizations before applying any one of
them, and retry only bounded transient failures. Cross-organization installation
is intentionally not atomic: each authorized organization transaction is.

## Repeatability and lifecycle

Migration 139 adds durable installer ownership to the existing installation
row; its ordinary tenant RLS remains intact. A transaction-scoped PostgreSQL
advisory lock serializes both installer and existing human installation by
organization and solution. Existing uniqueness constraints remain the final
race guard. The installer compares immutable identity, ceiling, owner, role,
lifecycle and every standing grant before returning an existing row. An extra
grant anywhere in the organization fails closed for explicit review. It never
adopts a human installation or a free-standing agent with a matching name.

Creation and the installation audit/outbox are committed in one transaction.
The audit actor is the verified system installer; the approved human remains
the accountable owner and grantor. A no-op request emits no new installation
creation audit. Failure before commit leaves no partial principal/grant/row;
if the commit succeeded but the response was lost, inspect returns the same
IDs and apply is a no-op. There is no request-level secret generation,
provider dispatch or migration execution in this endpoint.

An installed solution identifier has one active immutable agent revision.
Changing that revision, ceilings, role or ownership returns conflict; this
initial installer does not automate an in-place upgrade, ownership transfer,
disable, re-enable or uninstall. Existing admin lifecycle APIs remain separate
reviewed operations. The installer never deletes/recreates an agent to repair a
mismatch or revives a revoked installation. Historical principals, databases,
keys and durable runs are retained. Changing a routing solution identifier merely
to circumvent this conflict is not a supported upgrade procedure. A reviewed
version transition and in-flight runtime qualification remain separate work.

A solution's gateway upstream and frontend halves are delivered presence; there
is no solution registration secret or credential any more (#1056), and the module
Work Context is not a substitute for presence.

## Verification

From `module/services/accounts/code`:

```sh
go test -race -tags=pure . ./pkg/adapters ./pkg/infra
python3 tools/test_module_installer.py
```

The second command requires Docker, Go, and an already-present
`postgres:16-alpine` image. It creates a randomly named disposable container
bound to loopback, installs this checkout's store ledger, runs the real
PostgreSQL integration cases under the race detector, then removes only that
container. It never selects Kubernetes or cloud credentials.

Tests exercise real retained-key-format Work Context issuance/verification,
wrong secret/issuer/audience/expiry, policy expiry/removal, organization/module/
revision/permission expansion, transaction rollback, simultaneous first apply,
lost successful response, no-op repeat, extra grant drift, suspended owner and
refusal to adopt a human registration. HTTPS handler integration verifies a
single installation audit after repeated application. The optional
`MODULE_INSTALLER_CLIENT_SCRIPT` names a separately reviewed Python client;
the test hands it a temporary scenario containing the ephemeral HTTPS endpoint,
CA and local fixture credentials to qualify a consumer implementation against
this actual API. Those temporary files disappear with the test.

The host tests use the same private-host constructor as normal startup and
validated loopback TLS for all four operations and denial/default dispatch.
Their persistence is a test double; database transaction claims come only from
the separate PostgreSQL tests.

These checks establish local authentication and organization registration
repeatability. They do not establish fresh-cluster deployment, runtime secret
projection, mesh reachability, solution routing/UI enablement, controlled or
paid-provider execution, or signed-in UI-to-runtime acceptance. Those require
a designated isolated target and separate coordinated effects. The full
`codefly ci run` release gate and hosted integration remain mandatory.

## Proposed independent authority reference

The existing request accepts an optional `authorityReferenceVersion` set to
`accounts.module-installation-authority/v1`. Omission preserves the existing
response byte shape (no new authority field). An unsupported version returns
400; it never silently falls back. A successful opted-in `ready` result also
contains:

```json
{
  "authorityReference": {
    "schemaVersion": "accounts.module-installation-authority/v1",
    "digest": "sha256:<64 lowercase hexadecimal characters>"
  }
}
```

Accounts produces this reference only after the existing delegation, tenant,
owner eligibility, exact role/ceiling, installation ownership and health checks
succeed. An absent installation has no reference. A transaction/audit/commit
error returns no result, including when the commit outcome is uncertain; inspect
again using the existing bounded recovery protocol. Generating a reference adds
no registration, grant, audit exemption or authority transition.

This is the identity of the verified installation contract, not a signature,
credential, software release, global authorization revision or promise of future
readiness. Consumers retain their trusted Accounts instance/issuer binding and
continue live authorization; this digest alone grants nothing. Revocation and
current policy checks still happen through the existing runtime mechanisms.

The versioned hash input is one JSON object with these exact keys:

- `schema_version`, set to the requested supported version;
- `module_id`, `agent_identifier`, `target_id`,
  from the authorized request. `target_id` is the immutable solution target the
  installation is for; at `/v1` this was `solution_identifier`, a free-text route
  alias, and replacing it is the field change the version step below records.
- `organization_id`, `principal_id`, `installation_id`, `scope_node_id`, `grant_id`,
  from the verified persisted installation;
- `owner_principal_id`, `role_id`, `role_permissions`, `allowed_audiences`,
  `allowed_scopes`, from the matching approved delegation;
- `installer_principal_id`, from the verified caller.

UUIDs are canonical lowercase, hyphenated and nonnil. Permission/audience/scope
sets are nonempty, bounded and duplicate-free, sorted by Go string ordering
(UTF-8 byte order). Object keys are sorted. Encoding is compact UTF-8 JSON with
HTML escaping disabled, no trailing newline, standard JSON control-character
escapes, and escaped U+2028/U+2029. The output is `sha256:` followed by the lowercase
hex digest. The golden test pins the encoded contract independently of the Go
encoder. Consumers use the opaque server result; they do not each reimplement
this calculation. A change to these fields or encoding requires a schema decision.

The current version is **`accounts.module-installation-authority/v2`**. `v1`
named `solution_identifier`; a route alias is reusable by a later binding, so an
authority reference built on it did not identify one installation over time. `v2`
names `target_id` instead. The version string and the field moved together, which
is what the schema decision means here: a consumer that pinned `v1` is refused by
name rather than handed a digest over different fields.

Software versions, image references, full deployment approval digests, display
labels, organization lookup spelling, installer credential material and delegation
expiry are absent. Organization identity uses the verified UUID, so case aliases
accepted by slug lookup preserve the reference. A
successful reinspection after an approved delegation renewal therefore retains
the reference when the installation contract is unchanged. Expired/revoked
policy still refuses inspection. The existing versioned `agentIdentifier` is
an authority selector: ordinary code updates retain it; changing it remains an
explicit approved installation transition. This does not loosen immutable-agent
or existing-installation conflict checks.

Shared installation tooling should carry this reference and the returned
principal ID into versioned, generated consumer configuration/projections. Keep
full desired-software identity on deployment approvals, target checks and
receipts. New consumers require the supported authority response and refuse a
missing or unknown version; old servers reject the new request field. Adopting
this response does not itself migrate an existing consumer, validate software
compatibility or qualify an installed rollout.

## Exact executable artifact consent

A consuming module can ask the internal `ModuleCapabilitiesService` to
`ApproveExecutableArtifact`, `AuthorizeExecutableArtifact`, or
`RevokeExecutableArtifact`. All three authenticate the module and independently
verify a current signed parent Work Context addressed to that module. Approval
and revocation require a person-present current organization administrator and
the installed activation permission. A delegated actor may check a prior
approval, but cannot turn the owner's identity into consent.

A platform super_admin declares `artifact_policies[<id>]` in the module's
grant in the module envelope:

```json
{
  "schema": "example.artifact/v1",
  "sources": {"acme.example": "acme/example"},
  "activate": {"resource": "definitions", "action": "configure"},
  "run": {"resource": "definitions", "action": "run"},
  "contracts": [
    {"kind": "engine", "name": "example/engine", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
  ],
  "required_kinds": ["engine"]
}
```

These are exact ceilings, without wildcards. `sources` maps the exported source
identity to the installation's actual solution identifier; an event namespace
never establishes source ownership. Each requested contract must be one of the
installed exact kind/name/digest triples, and every required kind must appear.
The module's compiler owns completeness of its dependency list and its versioned
subject encoding. The host owns approval and checks the declared ceilings; it
does not interpret another module's configuration or attest to a compiler hash.

The request names the installation and installed policy, then supplies
`identity {schema, source, subject, contracts, expected_revision}`. `subject` is
bounded to 65,536 bytes: the complete canonical exported identity under `schema`,
including all transitive content references and execution identities, never
prompts, executable bytes, bearer tokens, or service addresses. It is a protobuf
`bytes` field, represented as base64 in JSON. The module must specify one
canonical encoding, including empty arrays and declaration order. The host
preserves those bytes exactly. `expected_revision` is an int64 in both request
and response and is never decoded through a floating-point JSON value.

The host hashes its own versioned envelope containing tenant, module principal,
installation, policy ID and full policy, exact subject, ordered contracts and
revision. The response `schema_version` is `host.executable-artifact/v1`;
`qualified_name` names the immutable approval row and `digest` identifies that
whole envelope. This is explicit administrative approval, not publisher
attestation. The consuming module compares the returned revision, records the
Ref, and owns its activation compare-and-swap. An approval left by a failed
activation does not move any pointer or execute anything.

`AuthorizeExecutableArtifact` never inserts. Every call checks current parent
authority and permission, active healthy installation, exact source ownership,
current policy/contract ceilings, the exact approved row and revocation.
Approval is a durable tenant administrative decision, not an ongoing delegation
from its approver: administrator turnover does not invalidate committed consent.
The approver remains immutable audit attribution. A policy
change therefore invalidates existing consent. Explicitly re-approving an
already approved identity returns the same Ref after a lost response; replay
never revives a revoked identity. Approving again requires a new exact identity
(for example a new content version or activation revision), not replaying the
revoked one. Approval records are tenant-scoped, immutable
apart from terminal revocation, and survive independently of the consumer's DB.
They confer no dispatch, credential, artifact-read or sandbox authority.

Migration `19_executable_artifact_approvals` uses FORCE RLS with only tenant
access, column-limited revocation writes, and no delete privilege. Its down
migration refuses to erase retained approvals. Approval/revocation audit records
commit in the same transaction as the change. Real database coverage, including
concurrent retries, tenant isolation and terminal revocation, runs with:

```sh
python3 module/services/accounts/code/tools/test_module_installer.py --run '^TestExecutableArtifactPostgres'
```

Revocation takes `ModuleRevokeExecutableArtifactRequest` with
`parent_work_context_token`, `installation_id` and `approval_id` (the UUID at the
end of the returned qualified name). It looks up that retained row directly,
checks its original activation permission against the current parent and current
administrator, and revokes it even if its installation or policy is now disabled.
It does not require the old content graph to remain executable.

## Current installation identity for a module

`ModuleCapabilitiesService/GetCurrentInstallation` is an internal authority-port
read. Its only selector is `installation_id`; `parent_work_context_token` is
proof, not a source or tenant selector. The module presents its own Work Context
and the internal transport credential independently. The host verifies the
parent signature, issuer, expiry, current owner/actor authority revision and
live delegation revocation, then requires its audience to match the authenticated
module's installed prefix and its tenant to fit that module's grant.

This preserves `GetInstallation`'s organization-member metadata-read rule.
It introduces no permission vocabulary, operation binding, scope alias or token
mint. The owner must still be a current member. The tenant and owner come only
from the verified parent. The tenant-scoped store must return the exact requested
installation and tenant, ACTIVE with no revocation timestamp. Success contains
only `installation_id`, `tenant_id` and the exact host `solution_identifier`.
Absent, inactive, revoked or mismatched rows are refused. No requested source,
configuration, graph, grant or model identity is accepted or returned.

A success is a current observation, not a durable liveness proof or approval to
execute anything. Consumers retain their own operation authorization and re-read
on subsequent requests. This read neither consumes nor extends a parent replay
witness and never substitutes a viewer bearer or remints missing authority.

The TypeScript SDK includes this contract starting with package version
`0.3.17`. Artifact decision events are also part of the declared module
generator chain: regenerate the complete package projections when changing
these authority contracts, including the event catalog and communication docs.

## Readiness: whether an installation will work

`InstallationHealth` answers about the installation RECORD — it is active, its
owner of record is still an organisation administrator, its standing grant at the
authority root is there. It does not answer whether the module will do its job,
and conflating the two is how a deployment reports ten healthy installations over
a host that had silently dropped four operation bindings
(codefly-dev/module-platform-host#1167).

`ListOrganizationInstallations` therefore carries an `InstallationReadiness`
beside the health: `ready`, and one `ReadinessCondition` per unmet condition.
Each condition says what is unmet in the words of the part of the host that owns
the fact, who can clear it (`cleared_by`: the viewer, an organisation
administrator, a platform operator, or nobody) and what clears it (`action`,
including `NONE_AT_THIS_SURFACE` — an envelope that withholds a binding is a
platform operator's, and a surface offering a control that cannot work is the
failure this exists to end).

Readiness is COMPUTED, never stored, from facts this host already holds and
already reads for the same page:

| Condition | Read from |
| --- | --- |
| `INSTALL_STEP_PENDING`, `INSTALL_STEP_FAILED` | the installation's own status and `failure_reason` |
| `RECORD_UNHEALTHY` | the live `InstallationHealth`, restated as one condition in the same list |
| `MODULE_PRINCIPAL_OMITTED` | the derived module registry holds no principal for the target's module |
| `OPERATION_BINDING_OMITTED` | the applied manifest's cross-audience or headless bindings compared against the derived grant's operation audiences |
| `SOURCE_NOT_DELEGATED` | this organisation's sources, against the active `source_delegations` of a module that declares a source-delegation binding |
| `REACHED_MODULE_NOT_INSTALLED` | an audience the applied manifest invokes, with no active installation of that module in this organisation |

Nothing is asked of a module. That is the boundary: if readiness required a
module to answer, it would be a protocol change on every module rather than a
surface over the host's facts, and would have to be argued as one.

An omitted operation binding is reported by COMPARING the two published facts —
what the manifest asks and what the registry holds — not by re-running the
derivation. `module_principal_reconcile.go` owns the derivation and names each
omission in its own log; `installation_readiness.go` owns the comparison, so the
page states what is missing even when nobody was reading the boot log.

A binding containing only person `invoke`/`lookup` operations on the applied
authority's own principal does not require an outward operation-audience grant.
This follows the shared authority core's `IssueChild` self-audience rule and its
`decide.ScopesFor` operation selection: the person's current grants and parent
limits still bound the call. A headless or mixed binding is not exempt from the
comparison, nor is a binding addressed to another principal. Missing principals,
installation lifecycle/health and source delegations remain readiness conditions.
Capability consent, live installation fences and admission are still enforced by
their owners; this report grants nothing and does not prove a browser route or
operation succeeds.

`OrganizationInstallation.reached_modules` is the other half: the modules the
applied manifest declares it invokes on the asking person's own session, each
resolved to this organisation's installation of that module. A headless-only
binding is not in the set: it acts for no person, so no person's grant is needed.
The installation's own principal is not another reached module either, including
when a mixed self binding has a derived grant.
That set is what a grant of the solution CARRIES, below.

| Condition | Read from |
| --- | --- |
| `CARRIED_MODULE_ACCESS_NOT_DERIVED` | a grant of the solution that could carry nothing on a module it reaches: the chosen role permits none of what the solution consumes there, or the declared scope is narrowed to named resources |

## A grant of a solution carries the module access it declares it consumes

A solution reaches other modules **on the asking person's own session**. Its own
consumer-invoke ceiling bounds what it may do there, but the person still has to
hold authority on the reached module or the call is refused. On a validation cell
a team granted one solution was then refused by the FOUR modules that solution
reaches, in turn — four dialogs, each discovered by hitting a `Forbidden`. (The
modules are named in codefly-dev/module-platform-host#1167, not here: this host
has no build-time knowledge of a solution or of what it composes with.)

`GrantInstallationToTeam` now carries that access. Per module the solution
reaches and this organisation has installed, it derives a role **this host owns**
whose permissions are the solution's declared consumption for that module
INTERSECTED WITH the role the administrator chose, and grants that role to the
team at the **reached module's own authority-root node**. `carried` reports each
one in the grant's response.

The intersection is the point, not an optimisation. Writing the administrator's
chosen role at each reached module's root is cheaper and was rejected: it WIDENS
the person's own direct reach into that module to whatever the role permits
there, so they could call the module directly and not only through the solution.
What the derived role buys is that a person's direct reach into a reached module
is what the SOLUTION declared.

The declared consumption is read from the DERIVED registry's operation audience,
not from the manifest's ask: a scope the module envelope withheld is not
consumption, and readiness reports it as `OPERATION_BINDING_OMITTED` instead.

**Where it is recorded.** As an ordinary scope grant at the reached module's
authority-root node — the only thing that makes a module reachable — resolved by
the same `ListAccessibleScopes` / `CheckAccess` union as every other grant, so
there is no second answer to "what does this viewer reach". The one field that
distinguishes it is `scope_grants.derived_from_grant_id`, which names the grant
that caused it. The derived role carries its provenance in `roles.derived_from`:
the installation, the audience, and the chosen role.

**How it is revoked, with its cause.** `RevokeInstallationFromTeam` revokes every
derived grant of the grant it removes, first and in the same narrowing
transaction. `UninstallSolution` revokes every derived grant whose cause is a grant
at that installation's authority root. Both go through `revokeScopeApply`, so each
carries the same `scope.revoked` event and audit record as any other revocation.
`derived_from_grant_id` is `ON DELETE CASCADE`, which closes the paths that go
through neither — a bare `RevokeScope` of the cause, an organisation deletion — so
a derived grant can never outlive its cause even where nothing thought to remove
it. A derived grant **adds**: a team's own direct grant on a reached module has no
cause, is a different row, and survives untouched.

**A derived role is never conferred by hand.** `ListRoles` hides it, so no picker
offers it; `GrantScope` refuses it unless the write names a cause (which is a
parameter of the internal grant body, never a request field, so no caller can
claim one); `AssignRole` refuses it, because an organisation-wide assignment
would hand every member the module reach with no installation grant at all;
`ShareRecord` refuses it; `UpdateRole` and `DeleteRole` refuse it, one because an
edit would widen a live carried grant and the other because a delete would cascade
it away with no revocation to explain it; `CreateRole` writes the provenance
column NULL explicitly, so the tenant path cannot mint one; and the role catalog
importer excludes derived roles from its snapshot, because its plan updates and
removes the rows it believes it manages.

**The two refusals, stated rather than approximated.** A chosen role that permits
none of what the solution consumes there carries nothing and says so, reusing
`ErrRoleDoesNotExposeSolution` — this host already refuses a role that would
expose nothing, for the same reason. A declared scope narrowed to NAMED
RESOURCES also carries nothing: `role_permissions` is (resource, action) with no
resource-id column, so carrying it as the whole kind would grant more than the
solution declared. Both travel back in the grant's own response as
`CARRIED_MODULE_ACCESS_NOT_DERIVED` conditions, in the same vocabulary the setup
page reads, because a refusal a person meets later as a `Forbidden` is the failure
this replaces.

**Reconciliation has no background pass.** The derived set is a function of the
applied declaration, which a later generation may move. It is reconciled on the
NEXT grant or revoke of its cause: re-deriving replaces the role's permission set,
and a module no longer reached stops being re-derived. Until then, an applied
generation that narrows a declaration does not narrow the carried grants. A
re-derivation writes only what differs, so one that changes nothing leaves the
authorization revision where it is; two re-derivations of one cause serialize on
the role row, and the role ends at the declaration of the one that commits last.
