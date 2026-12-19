# Team access to hosted solution apps

## TL;DR

An installation manager can give an existing team access to one app within a solution. Each read also requires current installation rights and an operation in the signed release. Activation closes the ordinary page for **everyone on that installation**. Use only a disposable native host until the proposal and end-to-end module reads are verified.

## Choose a team and a role

Keep teams aligned with the people who work together. For example, grant the recruiting team **user** on Candidates and grant the interview panel **user** on Interviews. A coordinator who can stop interviews can have **admin** on Interviews. Give the coordinator **user** separately if they also need to conduct interviews. These are examples of assignments, not bundled apps.

An app is a reviewed set of views and operations under one installation. The solution keeps its data and principal. Removing someone from a team removes that path to access. Check their other teams before concluding they lost access. No app role can expand the person's installation permissions.

## Prepare a disposable host

1. Use a single Accounts process and a single gateway on a native local run. Select compatible local Core, authority-core, delivery and solutionhost sources for the experiment, including the CLI and the gateway's manifest reader. The released pins do not cover the experiment. Build Accounts with the `hostedapps` Go tag and set `CODEFLY_HOST_SOLUTION_APPS=1` on **both** services. Cluster runs reject the flag.
2. Apply [store migration 92](../../store/migrations/92_authority_core_apps.up.sql) through the host's migration path. This Accounts revision requires it even with the feature off. Policies and grants are control-plane records. Composite foreign keys keep the installation and team within the same organization.
3. Select a reviewed solution's apps in `solution.hosted-apps.codefly.yaml` beside its solution declaration before rendering. Use the [signed delivery path](../../../SOLUTION_REGISTRATION.md). Accounts verifies the applied generation. A selection under `testdata/` has no effect. Keep an ordinary installation as a control.

The host renders labels and buttons from the declaration. It loads no solution JavaScript for this view. Treat other scripts on the same origin as trusted.

## Try the access controls

1. Open **Admin → Solutions → Set up** at `/admin/solutions/<installationId>`. An eligible ordinary installation shows a preview to its grant manager. Review the app names, actions and signed digest. Opening the page changes nothing.
2. Choose **Activate protection** and confirm the digest and revision. The first activation uses revision zero. This closes the ordinary page and previous access paths for the entire installation. No team receives an app role automatically. There is no switch back to ordinary access here.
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

The old workspace requires an ordinary inspection result. For a JSON 404 on inspection the same-origin route also requires the gateway's `X-Codefly-App-Access: ordinary/v1` marker. A generic route miss, denial or outage withholds the workspace. A stale tab can remain visible. The gateway checks legacy data routes again. Shared public bundles load without credentials so another organization's protection cannot break a cold load.

[AppView](src/solutions/AppView.tsx) receives labels, operation IDs and host callbacks for ticketed actions on the selected app. Results display as text. After a selection, open the app again for fresh tickets. The UI keeps no persistent app cache. On a stale revision, denied action or uncertain change, use **Refresh apps** and check current access before trying again. No change or run is replayed automatically.

Tickets expire after two minutes and are consumed on presentation. After a restart open the app again. Accounts rechecks grants at issuance. The [gateway](../../auth-gateway/AGENTS.md) requires an explicit app decision matching the signed task before the module hop. The public IssueRequest remains unchanged.

## Audit, upgrade and recovery

- Check the host journal for the installation, app, operation, digest and policy revision. Access changes share a transaction with their audit entry. An unrecorded issuance is withheld. Authenticated refusals, including stale tickets and attempted self-grants, use the existing refusal journal. A journal outage still leaves the request denied.
- If a new delivery expands installation rights, review and approve the installation upgrade first. Unchanged rights can carry forward automatically. In either case, review the app candidate separately and choose **Approve new release**. Protection stays on and approval clears the previous app grants. Reassign teams explicitly. Missing or incompatible delivery blocks access.
- Suspend an app to stop access. Investigate the applied release, session and grants before a manager resumes it. To discard the experiment, uninstall the disposable protected installations first. Accounts checks for existing protection at startup with the feature off. The [down migration](../../store/migrations/92_authority_core_apps.down.sql) refuses while policies exist. Never bypass either check by deleting policy rows.

## Qualification limits

The [Accounts fixture](../../accounts/code/pkg/adapters/solution_apps_conformance_test.go) exercises sessions, signed delivery, PostgreSQL and the issuer. The [route tests](src/app/api/solution-apps/__tests__/route.test.ts) and [component tests](src/solutions/__tests__/SolutionApps.test.tsx) use doubles. The shared Authority apps profile separately checks both hosts over RPC. Activation includes the installation revision returned at review. Reinstalling the same release invalidates that approval and clears team grants.

Keep the examples inactive. The destination can now resolve its installation and namespace after a successful single-use app admission. Repeat metadata reads do not permit another execution. The RPC tests do not exercise a deployed intermediary or the browser-to-module path. Verify the exact runtime version used by the consuming solution and the full call before enabling the examples. Startup checks cannot protect against an already running incompatible replica. Do not mix service versions or enable this on a shared installation.
