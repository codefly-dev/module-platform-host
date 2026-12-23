# Team access to hosted solution apps

## TL;DR

An installation manager can give an existing team access to one app within a solution. Each read also requires current installation rights and an operation in the signed release. Activation closes the ordinary page for **everyone on that installation**. Use only a disposable native host until the proposal and end-to-end module reads are verified.

## Choose a team and a role

Keep teams aligned with the people who work together. For example, grant the recruiting team **user** on Candidates and grant the interview panel **user** on Interviews. A coordinator who can stop interviews can have **admin** on Interviews. Give the coordinator **user** separately if they also need to conduct interviews. These are examples of assignments, not bundled apps.

An app is a reviewed set of views and operations under one installation. The solution keeps its data and principal. Removing someone from a team removes that path to access. Check their other teams before concluding they lost access. No app role can expand the person's installation permissions.

## Prepare a disposable host

1. Use a single Accounts process and a single gateway on a disposable native local run. The default build includes the policy checks. To enable app operations, set `CODEFLY_HOST_SOLUTION_APPS=1` on **both** services. Cluster runs reject the flag. Keep the CLI, delivery writer and gateway manifest reader compatible. Never mix builds or settings against a shared store.
2. Apply [store migration 92](../../store/migrations/92_authority_core_apps.up.sql) through the host's migration path. This Accounts revision requires it even with the feature off. Policies and grants are control-plane records. Composite foreign keys keep the installation and team within the same organization.
3. Select a reviewed solution's apps in `solution.hosted-apps.codefly.yaml` beside its solution declaration before rendering. Use the [signed delivery path](../../../SOLUTION_REGISTRATION.md). Accounts verifies the applied generation. A selection under `testdata/` has no effect. Keep an ordinary installation as a control.

The host renders labels and buttons from the declaration. It loads no solution JavaScript for this view. Treat other scripts on the same origin as trusted.

## Try the access controls

1. Open **Admin → Solutions → Set up** at `/admin/solutions/<installationId>`. An eligible ordinary installation shows a preview to its grant manager. Review the app names, actions and signed digest. Opening the page changes nothing.
2. Choose **Activate protection** and confirm the digest and revision. The first activation uses app policy revision zero. The gateway also requires the positive installation revision from the reviewed view. Refresh and review again if either revision changes. This closes the ordinary page and previous access paths for the entire installation. No team receives an app role automatically. There is no switch back to ordinary access here.
3. Keep the required installation roles in Setup. Choose an existing team and an app role under **Protected apps**, then review and confirm. The review shows the team's direct installation roles when the host can read them. A person can also hold installation access separately. The grant adds no installation rights.
4. Open **Admin → Teams** at `/admin/teams/<teamId>` to check or change this team's app grants. Members inherit roles through all their current teams. Removing one grant can leave another path to that same role.
5. Use **View my apps** or share the signed-in path `/solution-apps/<installationId>` with a member. It works without a registered remote. An entitled solution page at `/s/<solutionId>` also checks protection before mounting its workspace, settings and dashboard. Module pages keep their existing flow.

| Role | Controls |
| --- | --- |
| Installation grant manager | Activate, grant, revoke, suspend and resume in Setup. Grant and revoke on the team page. Managers without organization administration can manage protected apps on the signed-in installation link. |
| App admin | Inspect grants and suspend that app in the signed-in view. Only a manager can restore it. |
| App user | Open the app and run its approved actions. Admin alone grants no reads. |

Use your own confirmed session. A cast, role view or impersonation cannot change access or run actions. A review identifies the change and its revision for audit. The gateway and Accounts decide access and own the audit record.

## Request and recovery behavior

The [app session](src/solutions/use-app-session.ts) posts JSON to the [same-origin route](src/app/api/solution-apps/route.ts). That route checks the configured public origin, resolves the gateway and builds fresh headers for `/_solution-apps`. Only the viewer bearer travels with the host's trusted headers. The browser cannot choose a destination, request body for a module, or action context.

Accounts refuses to start with app operations disabled if protected installations exist. Even when disabled, the gateway asks Accounts about protection on each inspection and named legacy route. Accounts checks the signed-in organization and the live installation before marking an ordinary page. A gateway with a missing workload credential or an older Accounts instance without that private route will withhold the workspace. Upgrade Accounts first and verify access on the disposable host before enabling app operations.

The old workspace requires an ordinary inspection result. For a JSON 404 on inspection the same-origin route also requires the gateway's `X-Codefly-App-Access: ordinary/v1` marker. A generic route miss, denial or outage withholds the workspace. A stale tab can remain visible. The gateway checks legacy data routes again. Shared public bundles load without credentials so another organization's protection cannot break a cold load.

[AppView](src/solutions/AppView.tsx) receives labels, operation IDs and host callbacks for ticketed actions on the selected app. Results display as text. After a selection, open the app again for fresh tickets. The UI keeps no persistent app cache. On a stale revision, denied action or uncertain change, use **Refresh apps** and check current access before trying again. No change or run is replayed automatically.

Tickets expire after two minutes and are consumed on presentation. One session can hold up to 512 outstanding tickets across its apps. The process holds up to 4,096. If the full set for an app cannot fit, opening it fails without consuming capacity. Wait for tickets to expire before retrying. After a restart open the app again. Accounts rechecks grants at issuance. The [gateway](../../auth-gateway/AGENTS.md) requires an explicit app decision matching the signed task before the module hop. The public IssueRequest remains unchanged.

## Audit, upgrade and recovery

- Check the host journal for the installation, app, operation, digest and policy revision. Access changes share a transaction with their audit entry. An unrecorded issuance is withheld. Authenticated refusals, including stale tickets and attempted self-grants, use the existing refusal journal. A journal outage still leaves the request denied.
- If a new delivery expands installation rights, review and approve the installation upgrade first. Unchanged rights can carry forward automatically. In either case, review the app candidate separately and choose **Approve new release**. Protection stays on and approval clears the previous app grants. Reassign teams explicitly. Missing or incompatible delivery blocks access.
- Suspend an app to stop access. Investigate the applied release, session and grants before a manager resumes it. To discard the experiment, uninstall the disposable protected installations first. Accounts checks for existing protection at startup with the feature off. The [down migration](../../store/migrations/92_authority_core_apps.down.sql) refuses while policies exist. Never bypass either check by deleting policy rows.

## Check permissions after delivery

Run the [permission check](scripts/check-solution-permissions.mjs) from a trusted operator checkout of this frontend with Node 24, the locked development dependencies and Chrome installed. Use it after approving a signed release on a disposable native host. It does not run automatically or require credentials in a serving process. Keep cluster activation off.

1. Seed a deterministic, non-sensitive fixture. Choose a read with a reviewed public result. Record the expected object independently of the host response. Do not use writes, live customer records or unpredictable fixture data.
2. Sign in two ordinary people in the same organization. Give both only the installation `user` role. Give the first app `user` through a team. Make sure the second has no role on that app through any team. Neither should manage the installation. Use personal sessions without casts or role views.
3. Set `QA_PLAN` to the path of a JSON file like this one. Copy the active installation ID and approved digest from the delivery under test. Review the signed delivery and include every selected app. Add one row per bound read. Each time an app opens, its ticketed operations must match the planned reads for that target, installation, digest and app. Missing, extra or duplicate ticketed operations stop the check before dispatch. Labels without tickets require no row.

```json
{
  "organizationId": "test-org",
  "allowedPersonId": "test-reader",
  "deniedPersonId": "test-member",
  "checks": [
    {
      "target": "desk",
      "installationId": "test-installation",
      "digest": "approved-digest",
      "app": "browse",
      "operation": "items.list",
      "expected": { "items": [{ "id": "fixture" }] }
    }
  ]
}
```

Supply the trusted frontend origin without a trailing slash (HTTPS or loopback HTTP). Pass **all** solution targets from the deployment inventory as separate arguments after the file, independently of the plan. The example covers a single target. Feed short-lived session bearers on standard input as a JSON object with keys `allowed` and `denied`. Here `SESSION_PIPE` names a private pipe from the credential provider. Keep credentials out of arguments, files and logs. Leave browser tracing and debug logging off.

```sh
npm run check:solution-permissions -- "$FRONTEND_ORIGIN" "$QA_PLAN" desk < "$SESSION_PIPE"
```

Results must match `expected` exactly. For a reviewed read that reports the server read time, set `"verifyReadTime": true` on the check in both plans. Leave only the top-level `readUnixMillis` out of `expected`. The checker requires that field to be a canonical decimal string in the interval between sending the read and receiving the response. Run this check with synchronized clocks. Include every other field and use nonempty, distinct seeded data. A timestamp by itself cannot demonstrate isolation.

The check uses two isolated browser contexts and an empty same-origin page. It verifies each identity and active installation through the public frontend, opens the approved app as the reader, requires a 403 when the other member opens it, compares the ticketed result exactly and requires a 403 on replay. Missing targets, expired sessions, outages and mismatches fail the run. Hold promotion on a nonzero exit. Review the host journal for the underlying decisions.

Compare the list of apps and bindings with the signed delivery independently. The checker cannot detect an entire app missing from the plan or a bound read omitted from both the plan and the returned tickets. This tests browser requests for the listed reads. It does not exercise the login UI, change grants, validate every field a module could return or prove live revocation. Keep the native conformance and upgrade checks alongside it.

### Check isolation across two organizations

For a release rehearsal, create the same signed installations in two disposable organizations. Use four distinct ordinary people, a reader and an ungranted member for each organization. Record one plan per organization using the format above. Match every target, app, operation and digest across plans. Each pair must have different installation IDs and independently seeded, distinguishable expected results. Two empty results cannot demonstrate isolation.

Pass both plans and the independent solution inventory. The private pipe supplies a JSON array of two objects in plan order, each with `allowed` and `denied` bearers.

```sh
npm run check:solution-permissions -- --two-tenants "$FRONTEND_ORIGIN" "$QA_PLAN_A" "$QA_PLAN_B" desk < "$SESSION_PIPE"
```

The checker runs the read, denial and replay checks for both organizations. Each reader must also receive an explicit app denial when inspecting or opening the other installation. A successful single-organization run provides no cross-tenant evidence.

## Qualification limits

The [Accounts fixture](../../accounts/code/pkg/adapters/solution_apps_conformance_test.go) exercises sessions, signed delivery, PostgreSQL and the issuer. The [route tests](src/app/api/solution-apps/__tests__/route.test.ts) and [component tests](src/solutions/__tests__/SolutionApps.test.tsx) use doubles. The shared Authority apps profile separately checks both hosts over RPC. Activation includes the installation revision returned at review. Reinstalling the same release invalidates that approval and clears team grants.

Keep the examples inactive. The destination can now resolve its installation and namespace after a successful single-use app admission. Repeat metadata reads do not permit another execution. The RPC tests do not exercise a deployed intermediary or the browser-to-module path. Verify the exact runtime version used by the consuming solution and the full call before enabling the examples. Startup checks cannot protect against an already running incompatible replica. Do not mix service versions or enable this on a shared installation.
