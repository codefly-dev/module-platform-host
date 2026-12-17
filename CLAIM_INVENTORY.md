# Claim inventory — root architecture documents

Audit finding A14 found that the root architecture documents assert things the
code no longer does, and in a few places things the code never did. This file is
the register that closes that loop: one row per load-bearing claim, naming the
executable evidence for it, what kind of claim it is, and who owns it.

It exists because the root documents are prose that nothing tests. Where a claim
*can* be machine-checked, the right answer is a gate rather than a row here — and
two of the rows below point at exactly that. Where a claim is about trust,
lifecycle, or failure semantics, no gate can carry it, and a reviewed row is the
best available evidence.

**Read the status column strictly.** In particular:

| Status | Means |
| --- | --- |
| **implemented** | shipped code, named below, with a test that fails if it regresses |
| **configured** | true of the shipped configuration; a deployment can set it otherwise |
| **operationally verified** | evidence exists from a running deployment, not only from tests |
| **planned** | designed and owned, not built |
| **historical** | was true; kept as a record of how something came to be, not as current state |
| **reviewed narrative** | a statement about trust, lifecycle, or failure semantics that no test can carry; its evidence is that a person reasoned about it and named the reasoning |
| **corrected** | the row records a claim this repository *used* to make and no longer does. Struck through, kept so a reader who remembers the old text can see it was retired deliberately rather than lost |
| **known drift, filed** | a claim that is wrong today, with an issue open against it. Do not rely on it |

Nothing here is marked **operationally verified**. Every row below is evidenced
by source, tests, or CI configuration in this repository, all of which run
against local fixtures and ephemeral containers. Live provider behaviour, cloud
failover, backup restoration, key-management operations under real rotation, and
any compliance posture are **not** established by anything in this repository and
must not be inferred from a row here. See
[Limits of this evidence](#limits-of-this-evidence).

## Authorization and database boundary

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| Three orthogonal authorization layers (handler gate, RBAC, RLS) | MODULE.md § Three layers of authorization; AUTHZ.md | `pkg/adapters/auth.go`, `pkg/business/service.go:CheckPermission`, store RLS migrations | implemented | accounts |
| The layers are **complementary, not interchangeable** — none is a backstop for another's bug | MODULE.md § Three layers of authorization | none; this is a reviewed statement about what each layer can and cannot decide | reviewed narrative | this issue (#541) |
| ~~"A bug in any one layer is caught by the others"~~ | MODULE.md, before this change | contradicted by #530 (team member from a foreign org is a correctly-scoped row) and #533 | **corrected** | #541 |
| Scope transitions are `WithOrgTx` / `WithUserTx` / `WithControlPlane`; there is no application-settable RLS bypass | MODULE.md, AUTHZ.md, module/DATABASE_AUTHORITY.md | `pkg/infra/tenant_tx.go`; the `app.bypass` setting is gone | implemented | accounts |
| ~~`WithBypass` / `SET LOCAL ROLE NONE` back to the session superuser~~ | MODULE.md, AUTHZ.md, RLS_PLAN.md, before this change | no such symbol exists | **corrected** (RLS_PLAN.md marked historical) | #541 |
| User-scoped relations carry forced RLS and enter through `WithUserTx` | module/DATABASE_AUTHORITY.md § Scope and RLS inventory | `34_rls_user_scoped`, `35_rls_sessions`, successors; `relationsByScope` | implemented | accounts |
| ~~`users` / `mfa_devices` / `notifications` / `oauth_state` / `refresh_tokens` are outside RLS, protected by `WHERE user_id = $1`~~ | MODULE.md skip-list and AUTHZ.md skip-list, before this change | the first three carry forced RLS; the last two do not exist | **corrected** | #541 |
| The documented relation inventory matches the executable one | module/DATABASE_AUTHORITY.md § Scope and RLS inventory | `TestDatabaseAuthorityScopeInventoryMatchesCode` (`module/tools`) fails on drift in either direction | implemented | #541 |
| `GetServiceInfo`'s RLS catalog (`serviceRLSTables`) reports the current protected set | `pkg/business/introspection.go` | **stale**: 25 hand-maintained entries against 38 tenant + 13 user relations, sourced "store migrations through 60" | known drift, filed | #556 |
| The daily audit archive is "sealed" | AUTHZ.md § The daily archive, `pkg/business/audit_archive.go` | the object is written create-if-absent and its SHA-256 digest is receipted in the audit log, so a replacement is **detectable**; the object is **not immutable** — that needs an object-lock/retention policy on the bucket, which belongs to the infrastructure that provisions it and does not exist yet. Read "sealed" as tamper-evident, never as WORM | **configured**, with the immutability half **planned** elsewhere | accounts |
| Scope-node role grants and installation identity ship | PLATFORM_REFERENCE.md §1.2 | `98_layered_access`, `112_installations`, `pkg/business/installations.go` | implemented | accounts |
| RLS table→migration adoption table | AUTHZ.md § RLS coverage | names `audit_export_configs`, dropped by store migration 102 | historical (labelled) | #541 |
| The tenant and user are bound and read under the platform Postgres library's own setting names, `codefly.current_tenant_id` / `codefly.current_user_id` | MODULE.md, AUTHZ.md, module/DATABASE_AUTHORITY.md, module/JOBS.md, module/services/accounts/AUTHZ.md | store migration `65_library_scope_settings`; `pkg/infra.TenantScopeSetting` / `UserScopeSetting`, which `WithScopeSettings` also hands the library's scoped pools; `TestEveryScopedPolicyReadsTheLibrarySettings` fails on any policy or function reading `app.current_*` outside the compatibility read; `rls-migration-gate.mjs` accepts only these two as the live name | implemented | #1293 |
| The rename is deployable: for one release every predicate reads the library's name with the host's retired one behind it, the host binds both generations, and a catalog that reads only the retired names is refused rather than served empty | module/services/store/migrations/README.md § The compatibility window, module/services/accounts/AGENTS.md, module/DATABASE_AUTHORITY.md, module/module.package.codefly.yaml breaking-changes | store migration `66_scope_settings_transition` = `module/tools/rls-scope-settings-transition.sql` (`TestMigration66IsTheShippedScopeSettingsRecipe`); `TestMigration66OpensTheScopeSettingCompatibilityWindow` admits a transaction binding either generation on a real cluster and refuses an unbound one; `requireCatalogReadsScopeSettings` with `TestScopeSettingRefusalReadsTheCatalogsVersion` and `TestCatalogScopeSettingCheckReadsTheLiveCatalog` | implemented, **window open** — the migration that closes it is `66_..._transition.down.sql`, uncut | #1293 |
| ~~`app.current_org_id` / `app.current_user_id` as the host's RLS settings~~ | RLS_PLAN.md, APPROVALS_DESIGN.md, module/docs/adr/0003, docs/authorization/2-proposals/0001, docs/authorization/3-implementation/spikes/ltree-record-shares.md | renamed by store migration 65; these five keep the old names because each records a design or a decision as it was written (and each already names the long-gone `app.bypass`) | historical (not rewritten) | #1293 |

## Gateway hot path

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| ~~"No network, no DB" on the hot path~~ | PRODUCTION_READY.md § Hot path, before this change | `checkJWT` performs a `jti` and a `sid` revocation read, and resolves its verifying key from a cached JWKS | **corrected** | #541 |
| Access-token validation is EdDSA-only with iss/aud/exp and 60s leeway | PRODUCTION_READY.md § Hot path | `ext_authz.go:checkJWT`, `ext_authz_unit_test.go` | implemented | auth-gateway |
| Verifying keys resolve by `kid` from a JWKS cached 5 min with a 10 min stale grace | PRODUCTION_READY.md § Hot path, § Security hardening | `access_keys.go`; `access_keys_test.go` | implemented (#532) | auth-gateway |
| Revocation answers are cached 3 s, bounded to 50 000 entries, and dropped for the presented `jti` on a logout route | PRODUCTION_READY.md § Hot path | `revocation.go`, `revocation_test.go` | implemented | auth-gateway |
| Revocation-store failure denies (503) unless explicitly configured fail-open | PRODUCTION_READY.md § Hot path | `revocationFailsOpen()` reads `SIDECAR_REVOCATION_FAIL_OPEN` from the `security` group; default false | configured | auth-gateway |
| Impersonation actor/subject semantics | PRODUCTION_READY.md, PLATFORM_REFERENCE.md §1.6 | `x-acting-as-user-id` is stamped from the `acting` claim; the actor/effective-subject model is under correction | planned | #533 |
| The historical `sidecar.go` file names and `LocalValidator` | SECURITY_REVIEW.md, PRODUCTION_READY.md before this change | renamed to `ext_authz.go` by #552; SECURITY_REVIEW.md keeps the old paths because it records findings as they were filed | historical | #541 (labelled, not rewritten) |
| The historical `pkg/infra/vault.go` location | SECURITY_REVIEW.md finding 5 (`HashKey` SHA-256 downgrade) | the transit code moved into `pkg/keyservice` when the key service gained a second backend; the fail-closed behaviour the finding asked for is kept, now in `Cipher.HashKey`. SECURITY_REVIEW.md keeps the old path because it records findings as they were filed | historical | #1013 (labelled, not rewritten) |
| Which service holds accounts' two keys | KEY_ROTATION.md § The key service | `pkg/keyservice`: selected per key family in the `key-service` group; the envelope key runs on `vault` or `kms`, the signing key on `vault` only until the Work Context signer, the delegation minter and the OAuth state signer accept a `crypto.Signer` | implemented (envelope) / blocked upstream (signing) | #1013 |
| Work Contexts are signed by a ring of keys that rotates with an overlap, read the same way by every replica | KEY_ROTATION.md § The Work Context key ring | `pkg/business/work_context_keyring.go` over the authority core's `authority.Keyring` rules, rows of `work_context_signing_keys` (migration 87); `pkg/infra/postgres_work_context_keyring_test.go` on the real store, and the rotation case of the conformance suite's `production` profile, claimed and run on the restartable host (`TestAccountsPassesTheProductionProfile`, `pkg/adapters/host_interface_production_test.go`) | implemented | #1412 |
| A `vault` service is deployed only where the environment's key service is Vault | ADR 0009; KEY_ROTATION.md § The same selection decides what is deployed; deployment/README.md § Composing no Vault; MODULE.md § Composing a subset of services | `gitops.go:resolveKeyService` withdraws the service AND every dependency edge to it under `key-service: kms`, and refuses a `cell-vault` handoff alongside it; `gitops_test.go` TestKMSKeyServiceComposesNoVaultAndLeavesLocalAlone, TestKMSKeyServiceWithdrawsTheVaultEdgeRatherThanGrantingReach, TestKMSKeyServiceRefusesACellVaultHandoffAlongsideIt, TestVaultKeyServiceKeepsBothVaultShapes, TestAWholeCompositionWithNoVaultRendersEveryEnvironment | implemented in the module agent; the per-environment declaration is not writable until the CLI's environment schema accepts it (next row), so the live route is leaving `vault` out of the composition's `services:` | #1128 |
| An environment's `key-service` cannot be declared yet, so an unstated selection keeps composing the Vault | deployment/README.md § Per environment: `key-service` | `workspace.codefly.yaml`'s environment block is parsed by the CLI's own `pkg/environments.Environment`, strictly and recursively, with no extension seam (core's `resources.Environment` has an inline `Extensions map[string]YAMLValue`; the CLI does not use it here). Verified against codefly 0.1.181: `field key-service not found in type environments.Environment`, which fails the whole workspace load. The same gap makes this module's documented `cell-vault` `auth-mode`/`egress-namespace` undeclarable. `gitops.go:resolveKeyService` defaults to `vault`; `gitops_test.go` TestAnUnstatedKeyServiceStillComposesTheVault pins that and inverts when the CLI field lands | known drift, filed against the CLI's environment schema | #1128 |
| The `vault` configuration group is declared by the key-service selection, not by the `vault` service's presence | module/AGENTS.md § Configuration; deployment/README.md § Composing no Vault; ADR 0009 § Decision | `main.go:regenerateServiceManifests` drops the group when `gitops.go:compositionSelectsVault` reports that no environment selects the vault backend, which both the manifest edit and the overlay render resolve through the one `resolveKeyService`; `gitops_test.go` TestTheVaultGroupFollowsTheSelectionAndNotTheVaultService (same inventory, selection moved), TestComposingWithoutAVaultSelectsTheCloudKeyServiceAndWithdrawsItsGroup, TestAnExplicitVaultKeyServiceWithNoVaultComposedIsRefused | implemented | #1128 |
| A hosted boot that selects the vault backend with the `vault` group withdrawn refuses by naming the group, not the first key in it | deployment/README.md § What `kms` takes away; ADR 0009 § Consequences | `work.go:requireVaultGroup`, registered in `requireStartupConfiguration` ahead of `requireKeyCustody`; `work_auth_test.go` TestAWithdrawnVaultGroupIsRefusedByItsOwnReason, TestStartupRefusesAHostedBootWithAWithdrawnVaultGroup (through the real boot path, with a positive control) | implemented | #1128 |
| Neither route to composing no Vault reaches a composition that pins a published release | deployment/README.md § Neither route reaches a composition that pins a release; ADR 0009 § Consequences; MODULE.md § Composing a subset of services | none, and none is possible from here: both routes are declarations in the CONSUMER's own `module.codefly.yaml` / `workspace.codefly.yaml`, which this module never writes. A pinned consumer keeps composing `vault` until it edits its own composition file, so a pin bump alone changes nothing | known limitation, stated rather than closed | #1128 |
| Every literal configuration key a service reads is declared in its group's shipped default | module/configurations/README.md § A key a group does not declare is inert; module/AGENTS.md § Configuration | `module/tools/workspace_configuration_dependencies_test.go` TestEveryWorkspaceGroupKeyReadIsDeclared, deriving the pairs from the `workspaceEnv` calls. Three optional credential-rotation slots stay inert, named with their reason in `keysNoGroupCanDeclare`: a secret-only group cannot ship an empty default, and a non-empty placeholder would read as a real retiring credential | implemented, with three named exemptions | #1128 |

## Release gates

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| `codefly ci run` is the canonical **service** gate and provider YAML reimplements none of it | RELEASE_GATES.md; AGENTS.md | `.github/workflows/ci.yml` `codefly-quality` / `codefly-supply-chain` / `codefly-build` | implemented | Codefly |
| ~~"GitHub Actions ... does not encode Go, Rust, Next.js, protobuf, dependency, container, or service-specific commands"~~ and ~~base integrity is "the one repository-specific gate"~~ | RELEASE_GATES.md, AGENTS.md, before this change | eleven repository-specific jobs run `node --test`, `go test`, `buf breaking`, `python3` and `npm` directly | **corrected** | #541 |
| The documented repository-specific gate list is the enforced one | RELEASE_GATES.md § Repository-specific gates; AGENTS.md | `release-gates.test.mjs` compares the table and both prose counts against `REQUIRED_GATES` | implemented | #541 |
| The complete audit runs `--fail-on-vuln=false`; a separate step enforces first-party findings fail-closed | RELEASE_GATES.md § Vulnerability policy | `.github/workflows/ci.yml` `codefly-supply-chain` | configured | Codefly + this repo |
| No artifact-writing job runs unless every mandatory gate actually succeeded | RELEASE_GATES.md § Publication gating | `scripts/ci/release-gates.mjs check` + `decide`, `release-gates.test.mjs` | implemented (#535) | this repo |
| Every context `main`'s ruleset requires runs on every pull request and queue entry, and the tree declares exactly that set | RELEASE_GATES.md § The contract test | `release-gates.mjs check` holds each `REQUIRED_CONTEXTS` job to `merge_group` and to its name, and `release-gates.test.mjs` keeps the affected-scoped gates out of the list; `release-gates.mjs contexts` reconciles it with the live ruleset from an admin credential, which no workflow token can do | implemented | this repo |
| Root `go test ./...` does not cover nested service modules | RELEASE_GATES.md, AGENTS.md | independent `go.mod` files (the root, `module/tools`, one per Go service); there is no `go.work` | implemented (documented) | #541 |
| `main` here is the only default branch in the organization merging through a queue, and `secure-saas-platform` the only other requiring any check | RELEASE_GATES.md § The fleet beyond this repository | `scripts/ci/release-gates.mjs fleet` — operator-run: reading branch configuration needs `Administration: read`, which no workflow token can hold, so no gate can carry this | reviewed narrative | #617 |

## Public registry contract

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| The public solutions `GET` carries only `{id, nav}` | AGENTS.md; `app/api/solutions/register/route.ts` | `route.test.ts` asserts the exact key set | implemented | #541 |
| The client-surface `GET` carries only `{id, title, origin, surfaces}` for the asked-for kind | AGENTS.md; `app/api/solutions/surfaces/route.ts` | `surfaces/__tests__/route.test.ts` asserts the exact key set, and that the origin rides along while the manifest path and backend service do not | implemented | #874 |
| ~~"nav-only … no upstreams", while the handler spread the whole manifest minus `dashboard`~~ | `route.ts` comment, before this change | the response carried `frontend.manifestUrl`, `exposedModule` and `backend` | **corrected** | #541 |
| Remote and backend detail is served only to a caller holding the cluster-internal token | `app/api/internal/solutions/route.ts` | `internal/solutions/__tests__/route.test.ts` | implemented | #541 |
| A freshly registered cross-origin remote loads with no rebuild | `src/proxy.ts` | `proxy-solution-csp.test.ts` — admitted origin, and self-only on an absent, malformed, unreachable, or token-rejected lookup | implemented | #541 |
| Solution registration is durable across replicas | `src/solutions/registry.ts` | **not implemented**: the registry is process-local | planned | #534 |
| The solution CSP depends on a reachable, token-gated loopback lookup | `src/proxy.ts`; `app/api/internal/solutions/route.ts` | `proxy-solution-csp.test.ts` covers all three degradations (secret unset, 401, unreachable), each to a self-only policy. The new route arrived under a documentation issue and has not been reviewed as a deployed surface — NetworkPolicy scope and the loopback shape are open | known drift, filed | #570 |
| ~~ADR-0002: "No branding or arbitrary CSS from remotes"~~ | `docs/adr/0002-remote-ui-tier-boundary.md` | **not enforced, and the CSP cannot be the enforcement point**: `style-src` carries `'unsafe-inline'` with no nonce/hash and the remote's JS runs in-origin via `'strict-dynamic'`, so a remote can always inject a global `<style>`; the remote also renders with no shadow root, iframe or cascade layer, so its CSS is document-global. #778 added the external-stylesheet form, a delivery mechanism rather than a new capability | known drift, filed | #791 |
| A registered remote can ship its own stylesheet | `server/security-headers.mjs`; `src/proxy.ts` | `security-headers.test.ts` + `proxy-solution-csp.test.ts` assert the origin reaches `style-src`. Holds only where chunks are served from the MANIFEST's origin — `manifestOrigin(frontend.manifestUrl)` is the sole source, so a CDN `publicPath` is still refused while `'strict-dynamic'` lets its script load anyway | known drift, filed | #792 |

## Unattended work and declared schedules

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| ~~This host fires nothing on a source's reconcile schedule~~ | MODULE.md § Unattended work; accounts/AGENTS.md § A datasource source is refreshed by three things | **withdrawn (#1112).** It was true and it meant no scheduled reconcile ran anywhere: nothing consumes the declaration, so a lost webhook became permanent and a pull provider never refreshed without "Sync now". The host's sweep is restored as a labelled stopgap | withdrawn | accounts |
| The host's reconcile sweep is a stopgap that stays deletable in one commit | MODULE.md § Unattended work; accounts/AGENTS.md § A datasource source is refreshed by three things | `TestTheStopgapSweepIsConfinedToTheFilesThatDeleteIt` (`pkg/business`) walks every non-test file's AST and fails on any of the sweep's six names outside the files its deletion list names; `TestStopgapSweepEnqueuesOnlyDueActiveSources`, `TestStopgapSweepRoutesAPullProviderToItsOwnEngine`, `TestStopgapSweepKeyIsTheDueInstantSoTwoReplicasAgree` and `TestStopgapSweepLeavesTheDeclarationUnchanged` assert its behaviour rather than its names | implemented | accounts |
| A reconcile capability is bound to the source it names, not to the organization | WORK_CONTEXTS.md § Triggers | `TestReconcileSourceRefusesACapabilityScopedToAnotherSource`, `TestLookupReconcileSourceTakesTheSameScopeGate` (`pkg/adapters`): an administrator's capability scoped to one source is refused on another and on an unconstrained kind, and reaches the receipt store for the source it names | implemented | accounts |
| A reconcile capability is bound to the source whose DELEGATION it carries, not just to a scoped one | WORK_CONTEXTS.md § Triggers | `TestAChildFromOneSourcesDelegationIsRefusedOnAnother` (`pkg/adapters`) mints a real capability whose binding scopes two sources, presents it through `authenticateSourceOperationContext`, and asserts the delegation's own source is admitted and the other refused; red under both mutations (dropping the gate, and re-discarding the delegation) | implemented | accounts |
| One occurrence's enqueue key is scoped by organization and source | accounts/AGENTS.md § A datasource source is refreshed by three things | `TestReconcileOccurrenceKeyIsScopedByOrgAndSource` (`pkg/business`): two organizations' sources under one caller-chosen effect identity produce different keys, each key names all three parts, and two attempts of one occurrence still agree | implemented | accounts |
| `DelegateSourceTriggers` is additive and refuses another member's personal source | WORK_CONTEXTS.md § Triggers | `TestDelegateSourceTriggersLeavesAnotherModulesDelegationAlone`, `TestDelegateSourceTriggersRefusesAnotherMembersPersonalSource` (`pkg/business`) assert the delegation rows: another module's survives active and owner-intact, nothing is revoked, and the owner's own call records | implemented | accounts |
| The declaration carries the field names the executing module validates | MODULE.md § Unattended work; WORK_CONTEXTS.md § Triggers | `TestTriggerDeclarationMatchesTheContractFieldNames`, `TestTriggerDeclarationUsesDeclaredPolicyValues` (`pkg/business`) | implemented | accounts |
| Only intervals a five-field cron can name are declarable; the rest are refused by name | accounts/AGENTS.md § A datasource source is refreshed by three things | `TestTriggerScheduleSpellsOnlyTheIntervalsCronCanName` (`pkg/business`) | implemented | accounts |
| An occurrence under the reference arm is minted from current facts, and the next one after a revocation is refused | MODULE.md § Unattended work; WORK_CONTEXTS.md § Triggers | `TestTriggerOccurrenceMintsFromTheReferenceAndIsRefusedAfterRevocation` (`pkg/adapters`) | implemented | accounts |
| The installation-principal arm mints for a binding whose audience is the executing module's own name | WORK_CONTEXTS.md § Triggers | `TestTriggerOccurrenceMintsFromTheInstallationBinding`, `TestTriggerIdentityWithoutADeclarationRefusesBothArms` (`pkg/adapters`) — the mint route alone | implemented | accounts |
| A binding may name its own module as the audience only when it declares a grant for work with no person present | WORK_CONTEXTS.md § Triggers | `TestSelfAudienceIsAcceptedOnlyForWorkWithNoPersonPresent` (`pkg/business`) asserts the accept side for headless scopes, delegation scopes and both, and the refusal with neither | implemented | accounts |
| The installation-principal arm serving the **reconcile** trigger | MODULE.md § Unattended work; WORK_CONTEXTS.md § Triggers | none, and it cannot as declared (#1112): the headless mint's 60s lifetime against the trigger's 10-minute deadline, an installation principal is not the organization member `ReconcileSource` requires, and `DeclareSourceTrigger` emits the field nowhere | planned | accounts |
| A revocation permanently stops an installed trigger | WORK_CONTEXTS.md § Triggers | none (#1112). The reference is the source id, so a reconnect records a new delegation the same reference resolves to. The host accepts the durable `delegation_id` form; the module-authority client a firing module mints through offers only `source_id` and asserts the answer matches it | planned | the module-authority client |
| "Sync now" admits `ReconcileSource` under a kit-minted effect identity, and a double press yields one receipt and one job | MODULE.md § Unattended work; saas-ui README § Datasources | `reconcile-pass.test.tsx` (`packages/saas-ui`) drives the panel: one identity per pass, the repeat press recovers through `LookupReconcileSource` without re-admitting, the identity survives a failure | implemented | frontend |
| No surface in this repository reaches a source sync without an effect identity | MODULE.md § Unattended work; saas-ui README § Datasources | `reconcile-is-the-only-manual-pass.test.ts` walks the TypeScript AST of `src` and the published packages and fails on any `syncSource` on a datasource client | implemented | frontend |
| A person's pass is listed beside the declared schedule's occurrences, with its effect identity | MODULE.md § Unattended work | none — the reconcile-schedules card that listed this browser's passes was deleted with the Data sources rewrite; that page states each schedule in one sentence and the Unattended work playground reads each declaration | not claimed | frontend |
| Every pass a source ever took, listed | — | none, and none is possible here: a receipt is recovered by identity and never enumerated | not claimed | accounts |
| A DECLARED schedule actually coming due, in a composed environment | MODULE.md § Unattended work ("what is not proven") | none — nothing in this repository composes a module that executes declared work, and the module that fires triggers keys one installed trigger per release name while this host declares every source under one | planned | #1081 |

## Handbook and interface surfaces

Generated interface documentation and story tracing are **not** owned here.
[#516](https://github.com/codefly-dev/module-platform-host/issues/516) owns the
handbook surface generation and the story-trace pipeline, and its gates
(`interface-docs-gate.mjs`, `story-trace-gate.mjs`) run in the `docs-sync` job.
This file deliberately adds no second pipeline and no second interface artifact;
it records engineering claims and their evidence, which is a different job from
projecting an interface.

## Naming and confidentiality

AGENTS.md § "Naming and confidentiality" forbids naming any real customer,
partner, employer, or downstream consumer anywhere in this repository, for
architectural reasons as much as legal ones: this module sits below its consumers
in the dependency graph and must carry no documentation-level knowledge of who
composes it.

A14 asked for a targeted cleanup of the prose covered by this change. What that
means concretely:

- Every document, comment and test this change touches was reviewed against the
  rule, and the two violations found in them — one in MODULE.md, one in
  RELEASE_GATES.md — were replaced with generic descriptions.
- **The repository-wide scrub was not done here.** Doing it inside this change
  would have buried the audit corrections in a rename, so it landed separately
  as #569, which added the gate and scrubbed the tree. The row below records the
  state now, not the state as of this change.

| Claim | Source | Executable evidence | Status | Owner |
| --- | --- | --- | --- | --- |
| No **text** file in the repository names a real customer, partner, employer, or downstream consumer | AGENTS.md § Naming and confidentiality | `node module/tools/naming-gate.mjs check` scans every tracked file's contents *and* its path (what `git ls-files` lists, staged included; a tree walk outside a work tree), holding its forbidden terms as digests rather than literals; `naming-gate.test.mjs` covers the matcher and asserts the shipped tree is clean. Both run in the `base-integrity` job | **implemented** | #569 |
| One checked-in **binary** descriptor still carries such a name | `packages/saas-sdk/generated/contract/contract.binpb` | **none — outside the gate's reach.** A compiled descriptor embeds its protos' comments, and the gate skips binaries, so nothing detects this | known drift, filed | #585 |
| No pull request **title**, **body**, or **commit message** merged after #707 names a real customer, partner, employer, or downstream consumer | AGENTS.md § Naming and confidentiality | `node module/tools/naming-gate.mjs records <base> <head>` runs the same digests through the same matcher over all three and fails the pull request; `naming-gate.test.mjs` covers it end to end over the CLI, including that the report names the matching mode and never the term or its line. Runs in the `base-integrity` job (a required context) on `pull_request`, and again in `naming-records.yml` on `edited`, which the other trigger set does not cover. Its range and its `merge_group` exclusion match the row below, for the same reasons | **implemented** | #707 |
| No commit **added by a pull request** publishes an author or committer email outside GitHub's no-reply domains, except an address the owner declared | AGENTS.md § Naming and confidentiality | `node module/tools/commit-identity-gate.mjs check <base>` allowlists `<id>+<login>@users.noreply.github.com`, `noreply@github.com` and the addresses declared (as sha256 digests) in `tools/commit-identity.json` over both fields of every commit in the range; `commit-identity-gate.test.mjs` covers the matcher and asserts the rejected address never reaches the report. Runs in the `base-integrity` job on `pull_request`, from the *current* base tip to the head sha — never from `base.sha`, which is fixed at the last push and would drag already-published commits into the range once the base moves. A `report` mode of the same gate also runs on `push` to `main`, as its own non-required `landed-identity` job, over `github.event.before..github.sha`, reporting — not preventing — a squash-merge author the pull-request run cannot see, because GitHub takes it from the merging account's profile email and the object does not exist until after every check has reported | **implemented** | #708, #827 |
| As of 2026-09-14, 506 of the 865 commits already on `main` carried a consumer domain in their author or committer email — a measurement taken then, not a running total | this repository's git history (and `cli`, `core`, `solution-runtime-go` likewise) | **none, and none possible without a history rewrite.** Both fields are part of the commit object, so changing one rewrites every descendant hash — breaking every clone, fork and open pull request — and GitHub serves the original objects until a Support request collects them. Rewriting is a disclosure decision weighed against that blast radius, and is **deliberately not taken**; the row above stops the count growing | accepted exposure, filed | #708 |

  The gate runs as a step of the `base-integrity` job rather than as a job of
  its own, so it is mandatory through that job and adds no row to
  § Repository-specific gates.

  Three limits on what the first row establishes, none of them closed here.
  It scans the working tree, so it does not un-publish the names already in
  this repository's git history or in its public issues — #707 later added the
  pull request check (the third row below), but what is already published stays
  published, which is why that row is scoped to records written after it. Note
  what that check does and does not do: it blocks the merge, not the
  publication, because by the time it runs the commit is already pushed to a
  public repository. Only `scripts/hooks/commit-msg` runs earlier than that, and
  it is opt-in. And it reads text: the
  accounts descriptor was regenerated with this change so that it matches its
  scrubbed proto, but the saas-sdk copy cannot be — `codefly generate client`
  refuses without `--force`, which also bumps the SDK toolchain, so it is
  #585's to regenerate rather than something to smuggle into a scrub. Until
  then that one file still spells a consumer's name in a public repository.
  What keeps this from recurring in the accounts descriptor is not the gate but
  the pair around it: the protos are scanned as text, and
  `codefly generate contracts --check` fails the build unless the descriptor
  matches them.
- No public denylist of real names is introduced by this file or by anything in
  this change, and no functional or operational identifier was renamed — a
  configuration key such as `SIDECAR_REVOCATION_FAIL_OPEN` keeps its name until a
  deliberate migration changes it, and is documented under the name it actually
  has.

## Limits of this evidence

- Everything above is evidenced by source, tests, or CI configuration **in this
  repository**. Tests run against local fixtures and ephemeral containers.
- No row establishes live provider behaviour (identity provider, email, billing,
  object storage), disaster recovery, backup restoration, high availability,
  failover, key-management operations under real rotation, or any compliance
  posture. Those need evidence from a running deployment, which this repository
  cannot produce.
- An open issue is not evidence of a capability, and closing one is not evidence
  that a capability was verified in a deployment.
- Rows marked **historical** describe documents kept as records. Do not read
  them as current state, and do not "fix" them into the present tense — that
  destroys the record.
