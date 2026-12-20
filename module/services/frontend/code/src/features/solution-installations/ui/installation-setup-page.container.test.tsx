import {
	cleanup,
	fireEvent,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { HttpResponse, http, type JsonBodyType } from "msw";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { OrgRole, PlatformRole } from "@/lib/auth-session";
import { renderInApp, rpc } from "@/test/container";
import { server } from "@/test/setup";
import { InstallationSetupPage } from "./installation-setup-page";

const session = vi.hoisted(() => ({
	organizationId: "org-1",
	isAuthenticated: true,
	orgRole: "owner" as OrgRole | undefined,
	platformRole: undefined as PlatformRole | undefined,
	switchOrganization: async () => {},
}));
vi.mock("@/lib/auth", () => ({ useAuth: () => session }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const SUITE_TARGET = "aaaaaaaa-0000-4000-8000-000000000011";
const DOCS_TARGET = "aaaaaaaa-0000-4000-8000-000000000012";
const SUITE_INSTALLATION = "bbbbbbbb-0000-4000-8000-000000000011";
const DOCS_INSTALLATION = "bbbbbbbb-0000-4000-8000-000000000012";
const USE_ROLE = "cccccccc-0000-4000-8000-000000000011";
const SUPPORT_TEAM = "eeeeeeee-0000-4000-8000-000000000011";

const suiteTarget = {
	targetId: SUITE_TARGET,
	bindingId: "binding-suite",
	routeAlias: "suite",
	releasePublisher: "acme",
	releaseName: "suite",
	releaseVersion: "2.0.0",
	openedGeneration: "4",
	appliedGeneration: "4",
	installed: true,
	kind: "solution",
};

const docsTarget = {
	...suiteTarget,
	targetId: DOCS_TARGET,
	bindingId: "binding-documents",
	routeAlias: "documents",
	releaseName: "documents",
	kind: "module",
};

function installation(overrides: Record<string, unknown> = {}) {
	return {
		installation: {
			id: SUITE_INSTALLATION,
			orgId: "org-1",
			targetId: SUITE_TARGET,
			status: "INSTALLATION_STATUS_ACTIVE",
			createdAt: "2026-10-01T00:00:00Z",
		},
		health: "INSTALLATION_HEALTH_HEALTHY",
		target: suiteTarget,
		rootScopePath: "root_wiki",
		grantedTeams: [],
		inheritedTeams: [],
		...overrides,
	};
}

const docsInstallation = {
	installation: {
		id: DOCS_INSTALLATION,
		orgId: "org-1",
		targetId: DOCS_TARGET,
		status: "INSTALLATION_STATUS_ACTIVE",
		createdAt: "2026-10-01T00:00:00Z",
	},
	health: "INSTALLATION_HEALTH_HEALTHY",
	target: docsTarget,
	rootScopePath: "root_documents",
	grantedTeams: [],
	inheritedTeams: [],
	readiness: { ready: true, unmet: [] },
};

it("uses shared solution roles without offering a legacy host grant", async () => {
	const grants = serve({
		installations: [
			installation({
				rootScopePath: "",
				readiness: { ready: true, unmet: [] },
			}),
		],
	});
	render();
	expect(
		await screen.findByText(
			/To give someone a role, add them to a team that has it/,
		),
	).toBeTruthy();
	expect(screen.queryByText("Team access on this host")).toBeNull();
	expect(screen.queryByRole("button", { name: "Grant a team" })).toBeNull();
	expect(grants).toHaveLength(0);
});

const roles = {
	roles: [
		{
			id: USE_ROLE,
			name: "Solution user",
			orgId: "org-1",
			permissions: [{ resource: "solution", action: "use" }],
		},
	],
};
const teams = {
	teams: [{ id: SUPPORT_TEAM, orgId: "org-1", name: "Support" }],
};

function serve(installationsBody: JsonBodyType, catalogue: unknown[] = []) {
	const grants: unknown[] = [];
	server.use(
		http.post(rpc("InstallationService", "ListAvailableSolutions"), () =>
			HttpResponse.json({ solutions: catalogue }),
		),
		http.post(rpc("InstallationService", "ListOrganizationInstallations"), () =>
			HttpResponse.json(installationsBody),
		),
		http.post(rpc("PermissionService", "ListRoles"), () =>
			HttpResponse.json(roles),
		),
		http.post(rpc("TeamService", "ListTeams"), () => HttpResponse.json(teams)),
		// The authority offers nothing an administrator chooses unless a test
		// says so: a module here is a supporting one.
		http.post("/host.installation.v1.OfferService/ListOffers", () =>
			HttpResponse.json({ offers: [] }),
		),
		// The shared Setup UI's read; a test about it answers it itself.
		http.post("/host.installation.v1.OfferService/ReviewOffer", () =>
			HttpResponse.json(
				{ code: "not_found", message: '"suite" is not delivered here' },
				{ status: 404 },
			),
		),
		http.post(
			rpc("InstallationService", "GrantInstallationToTeam"),
			async ({ request }) => {
				grants.push(await request.json());
				// The host answers with what the grant CARRIED and what it could
				// not, which is what the page shows next.
				return HttpResponse.json({
					grant: { id: `grant-${grants.length}` },
					carried: [
						{
							audience: "documents",
							installationId: DOCS_INSTALLATION,
							scopePath: "org.docs",
							roleId: "derived-1",
							scopes: ["evidence:read"],
						},
					],
					unmet: [
						{
							kind: "READINESS_CONDITION_KIND_CARRIED_MODULE_ACCESS_NOT_DERIVED",
							subject: "notes",
							detail: "This organisation has not installed notes.",
							clearedBy: "READINESS_CLEARED_BY_ORGANIZATION_ADMIN",
							action: "READINESS_ACTION_NONE_AT_THIS_SURFACE",
						},
					],
				});
			},
		),
	);
	return grants;
}

// The route page is the server shell: it awaits its params and gates on the
// same permission as the listing. The tests drive the client component it
// renders, as every other admin detail page's tests do.
function render() {
	return renderInApp(
		<InstallationSetupPage installationId={SUITE_INSTALLATION} />,
	);
}

beforeEach(() => {
	server.use(
		http.post("/api/solution-apps", () =>
			HttpResponse.json(
				{ error: "No app declaration." },
				{ status: 404, headers: { "X-Codefly-App-Access": "ordinary/v1" } },
			),
		),
	);
	session.organizationId = "org-1";
	session.isAuthenticated = true;
	session.orgRole = "owner";
	vi.clearAllMocks();
});
afterEach(cleanup);

// The whole bug: the record is healthy and the thing does not work. The page
// says so, names the binding, says who can clear it, and does NOT offer an act
// that cannot work.
it("reports an omitted binding over a healthy record, with its owner and no false action", async () => {
	serve({
		installations: [
			installation({
				readiness: {
					ready: false,
					unmet: [
						{
							kind: "READINESS_CONDITION_KIND_OPERATION_BINDING_OMITTED",
							subject: "runtime-admission",
							detail:
								'The applied manifest of "documents" asks for operation binding "runtime-admission" and the host derived nothing for it.',
							clearedBy: "READINESS_CLEARED_BY_PLATFORM_OPERATOR",
							action: "READINESS_ACTION_NONE_AT_THIS_SURFACE",
						},
					],
				},
			}),
		],
	});
	render();

	expect(
		await screen.findByText("A declared operation binding derived nothing"),
	).toBeTruthy();
	expect(await screen.findByText("runtime-admission")).toBeTruthy();
	expect(
		await screen.findByText("Cleared by: A platform operator"),
	).toBeTruthy();
	expect(
		await screen.findByText(
			"No action here clears this. The reason above says where it is cleared.",
		),
	).toBeTruthy();
	// Health is still healthy on the same page, and readiness disagrees with it.
	expect(await screen.findByLabelText("Readiness")).toBeTruthy();
	expect(await screen.findByText("Not ready — 1 unmet condition")).toBeTruthy();
});

// A source condition is cleared by the reader, at the surface that owns
// reconnecting a source.
it("sends a source with no delegation to the surface that reconnects it", async () => {
	serve({
		installations: [
			installation({
				readiness: {
					ready: false,
					unmet: [
						{
							kind: "READINESS_CONDITION_KIND_SOURCE_NOT_DELEGATED",
							subject: "acme/connected",
							sourceId: "source-1",
							detail: "The source has no active delegation to documents.",
							clearedBy: "READINESS_CLEARED_BY_VIEWER",
							action: "READINESS_ACTION_RECONNECT_SOURCE",
						},
					],
				},
			}),
		],
	});
	render();

	expect(await screen.findByText("Cleared by: You")).toBeTruthy();
	const link = await screen.findByRole("link", {
		name: "Reconnect this source",
	});
	expect(link.getAttribute("href")).toBe("/admin/datasources");
});

// The four refusals on a validation cell. A grant here is ONE act: it carries
// the access the solution declares it consumes on every module it reaches, so no
// per-module step is offered, and the page reports what was carried and where
// nothing could be — in the host's own words, from the grant's own response.
it("grants once, and reports what that grant carried", async () => {
	const grants = serve({
		installations: [
			installation({
				readiness: { ready: true, unmet: [] },
				reachedModules: [
					{
						audience: "documents",
						installationId: DOCS_INSTALLATION,
						routeAlias: "documents",
					},
					{ audience: "notes", installationId: "", routeAlias: "" },
				],
			}),
			docsInstallation,
		],
	});
	render();

	expect(
		await screen.findByText(
			"A grant here also carries the modules this reaches",
		),
	).toBeTruthy();

	fireEvent.click(await screen.findByRole("button", { name: "Grant a team" }));
	const dialog = await screen.findByRole("dialog");
	// No per-module choice is offered: one grant, one act.
	expect(within(dialog).queryAllByRole("checkbox")).toEqual([]);

	for (const [label, option] of [
		["Team", "Support"],
		["Role", "Solution user — An activity without a description"],
	] as const) {
		const control = within(dialog).getByRole("combobox", { name: label });
		await waitFor(() =>
			expect((control as HTMLButtonElement).disabled).toBe(false),
		);
		fireEvent.click(control);
		const item = await screen.findByRole("option", { name: option });
		fireEvent.pointerDown(item, { pointerType: "mouse" });
		fireEvent.click(item);
	}
	fireEvent.click(within(dialog).getByRole("button", { name: "Grant" }));

	await waitFor(() => expect(grants.length).toBe(1));
	expect(grants).toEqual([
		{
			orgId: "org-1",
			installationId: SUITE_INSTALLATION,
			teamId: SUPPORT_TEAM,
			roleId: USE_ROLE,
		},
	]);

	// What it carried, and the one module where it carried nothing — stated here
	// rather than met later as a bare Forbidden on a page.
	expect(await screen.findByText("What that grant carried")).toBeTruthy();
	expect(await screen.findByText("documents: evidence:read")).toBeTruthy();
	expect(
		await screen.findByText(/This organisation has not installed notes\./),
	).toBeTruthy();
});

// The page mounts the one Setup UI for this installation's solution: the
// authority's answer through the host installation interface, at the
// organization the session is at, beside this host's own team access.
it("shows the solution's roles, what they grant and who holds them, from the authority", async () => {
	serve({
		installations: [installation({ readiness: { ready: true, unmet: [] } })],
	});
	const asked: { procedure: string; body: unknown }[] = [];
	const host = (procedure: string, answer: JsonBodyType) =>
		http.post(`/host.installation.v1.${procedure}`, async ({ request }) => {
			asked.push({ procedure, body: await request.json() });
			return HttpResponse.json(answer);
		});
	server.use(
		host("OfferService/ReviewOffer", {
			target: "suite",
			approval: { targetId: "suite", generation: "3", digest: "sha256:suite" },
			installation: {
				id: "core-suite",
				organizationId: "org-1",
				target: "suite",
				status: "STATUS_ACTIVE",
				revision: "2",
				role: "user",
			},
			ceiling: [
				{
					binding: "documents",
					module: "documents",
					scopes: [{ resourceKind: "example-records", actions: ["read"] }],
				},
			],
			roles: [
				{
					name: "user",
					scopes: [{ resourceKind: "suite.page", actions: ["read"] }],
					capabilities: [
						{
							module: "suite",
							operation: "GET /pages/{id}",
							requires: [{ resourceKind: "suite.page", actions: ["read"] }],
						},
					],
				},
			],
		}),
		host("InstallationService/ListRoleGrants", {
			grants: [{ role: "user", teamId: SUPPORT_TEAM }],
		}),
	);
	render();

	// Each role reads what its holder can do and who has it, a team linked to
	// its page; the operations, by module, wait behind the technical details.
	const user = within(await screen.findByRole("region", { name: "Role user" }));
	expect(user.getByText("Read pages")).toBeTruthy();
	expect(
		(await user.findByRole("link", { name: "Team Support" })).getAttribute(
			"href",
		),
	).toBe(`/admin/teams/${SUPPORT_TEAM}`);
	expect(screen.queryByText("GET /pages/{id}")).toBeNull();
	fireEvent.click(screen.getByRole("button", { name: "Technical details" }));
	fireEvent.click(
		await screen.findByRole("button", { name: /^suite · 1 operation/ }),
	);
	expect(await screen.findByText("GET /pages/{id}")).toBeTruthy();
	// The status line carries the host's readiness and health.
	const status = within(screen.getByRole("list", { name: "Status" }));
	expect(status.getByText("Installed")).toBeTruthy();
	expect(status.getByText("Ready")).toBeTruthy();
	expect(status.getByText("Healthy")).toBeTruthy();
	expect(screen.getByText("Team access on this host")).toBeTruthy();
	expect(asked[0]).toEqual({
		procedure: "OfferService/ReviewOffer",
		body: { organizationId: "org-1", target: "suite" },
	});
	expect(asked[1]).toEqual({
		procedure: "InstallationService/ListRoleGrants",
		body: { organizationId: "org-1", installationId: "core-suite" },
	});
});

// A solution whose declaration requires another module without binding to it
// reaches that module as the person, not as itself. The authority carries the
// edge apart from the ceiling, so a page listing the ceiling alone said "calls
// no other module" of it; and this host reads no composed tool bindings, which
// the page states as the limit it is, not as reassurance.
it("names a required module in the ceiling, explains roles that cover no operation, and says why no tool is shown", async () => {
	serve({
		installations: [installation({ readiness: { ready: true, unmet: [] } })],
	});
	server.use(
		http.post("/host.installation.v1.OfferService/ReviewOffer", () =>
			HttpResponse.json({
				target: "suite",
				approval: {
					targetId: "suite",
					generation: "3",
					digest: "sha256:suite",
				},
				installation: {
					id: "core-suite",
					organizationId: "org-1",
					target: "suite",
					status: "STATUS_ACTIVE",
					revision: "2",
					role: "none",
				},
				toolsComposed: false,
				installationRole: "none",
				ceiling: [],
				edgeDependencies: [{ module: "records", presence: "required" }],
				roles: [
					{
						name: "assistant",
						scopes: [{ resourceKind: "suite.assistant", actions: ["use"] }],
						capabilities: [],
					},
				],
			}),
		),
		http.post("/host.installation.v1.InstallationService/ListRoleGrants", () =>
			HttpResponse.json({ grants: [] }),
		),
	);
	render();

	// The ceiling, the operations and the tool note are an engineer's: closed
	// until asked for, and plain when opened.
	expect(screen.queryByRole("list", { name: "Permission ceiling" })).toBeNull();
	fireEvent.click(
		await screen.findByRole("button", { name: "Technical details" }),
	);
	const ceiling = within(
		await screen.findByRole("list", { name: "Permission ceiling" }),
	);
	const records = ceiling.getByText("records").closest("li");
	expect(records?.textContent).toContain(
		"Reached as the person using the solution",
	);
	expect(records?.textContent).toContain(
		"Required: the solution does not work without it.",
	);
	expect(screen.queryByText("The solution calls no other module.")).toBeNull();
	expect(
		screen.getByText(
			"No delivered module declares an operation these roles cover.",
		),
	).toBeTruthy();
	expect(
		screen.getByText(
			"Agent tools are not listed: this host does not read them.",
		),
	).toBeTruthy();
	expect(screen.queryByText(/Agent tools cannot be shown/)).toBeNull();
	expect(screen.queryByText(/nothing about this installation/)).toBeNull();
});

// A module page that declares roles is set up through its roles, as a
// solution is. Its offer carries no consent digest (the authority installs no
// module), so it has no staged team picker: Setup's role grant form, the
// authority's GrantRole, is how each role takes a team.
it("a set-up module page's grants are edited from its Setup page", async () => {
	const page = {
		...suiteTarget,
		kind: "module",
		roles: ["admin", "user"],
	};
	serve(
		{
			installations: [
				installation({ target: page, readiness: { ready: true, unmet: [] } }),
			],
		},
		[page],
	);
	const changes: { procedure: string; body: unknown }[] = [];
	const host = (procedure: string) =>
		`http://localhost:3000/host.installation.v1.InstallationService/${procedure}`;
	server.use(
		// The offer read is refused for a module; the page never needs it.
		http.post(host("List"), () =>
			HttpResponse.json({
				installations: [
					{
						id: SUITE_INSTALLATION,
						organizationId: "org-1",
						target: "suite",
						status: "STATUS_ACTIVE",
						roles: ["admin", "user"],
					},
				],
			}),
		),
		http.post(host("ListRoleGrants"), () =>
			HttpResponse.json({
				grants: [
					{
						installationId: SUITE_INSTALLATION,
						role: "user",
						teamId: SUPPORT_TEAM,
					},
				],
			}),
		),
		...["GrantRole", "RevokeRole"].map((procedure) =>
			http.post(host(procedure), async ({ request }) => {
				changes.push({ procedure, body: await request.json() });
				return HttpResponse.json({ id: SUITE_INSTALLATION });
			}),
		),
	);
	render();

	const user = within(await screen.findByRole("region", { name: "Role user" }));
	const holders = within(
		await user.findByRole("list", { name: "Who has Suite user" }),
	);
	await holders.findByRole("link", { name: "Team Support" });
	fireEvent.click(
		holders.getByRole("button", {
			name: "Remove Suite user from Team Support",
		}),
	);
	// Support is the user role's only holder: it asks before leaving nobody.
	expect(
		screen.getByText(/Nobody will have Suite user access to suite./),
	).toBeTruthy();
	expect(changes).toHaveLength(0);
	fireEvent.click(screen.getByRole("button", { name: "Remove access" }));
	await waitFor(() => expect(changes).toHaveLength(1));
	expect(changes[0]).toEqual({
		procedure: "RevokeRole",
		body: {
			organizationId: "org-1",
			installationId: SUITE_INSTALLATION,
			role: "user",
			teamId: SUPPORT_TEAM,
		},
	});
	const admin = within(screen.getByRole("region", { name: "Role admin" }));
	expect(admin.getByText("Nobody has it yet.")).toBeTruthy();
	// The role reads as the page's, never as the organization's admin.
	expect(admin.getByRole("heading", { name: "Suite admin" })).toBeTruthy();
	fireEvent.click(admin.getByLabelText("Person or team"));
	const team = await screen.findByRole("option", { name: "Team Support" });
	fireEvent.pointerDown(team, { pointerType: "mouse" });
	fireEvent.click(team);
	fireEvent.click(
		admin.getByRole("button", { name: "Give Suite admin access" }),
	);
	await waitFor(() => expect(changes).toHaveLength(2));
	expect(changes[1]).toEqual({
		procedure: "GrantRole",
		body: {
			organizationId: "org-1",
			installationId: SUITE_INSTALLATION,
			role: "admin",
			teamId: SUPPORT_TEAM,
		},
	});
	// Its roles are the one grant form: no host team access card beside them.
	expect(screen.queryByText("Team access on this host")).toBeNull();
	// A module page is listed with the solutions, so that is where it leads back.
	expect(
		screen.getByRole("link", { name: "Solutions" }).getAttribute("href"),
	).toBe("/admin/solutions");
	expect(screen.getByText(/^Module page — /)).toBeTruthy();
});

// A module that declares no roles keeps this host's own team access card.
it("keeps the host team access card for a module the authority reads no roles of", async () => {
	serve({
		installations: [
			installation({
				target: { ...suiteTarget, kind: "module" },
				readiness: { ready: true, unmet: [] },
			}),
		],
	});
	render();
	expect(await screen.findByText("Team access on this host")).toBeTruthy();
	expect(screen.queryByRole("region", { name: "Team access" })).toBeNull();
	// A supporting module is administered apart from the solutions.
	expect(
		screen
			.getByRole("link", { name: "Supporting modules" })
			.getAttribute("href"),
	).toBe("/admin/solutions?view=modules");
	expect(screen.getByText(/^Module — /)).toBeTruthy();
});

// An update the authority offers is named on the installation's own page, in
// the roles' words, with what can't be reached right now, and is reviewed
// from there.
it("says what an update asks and what can't be reached, and reviews the update from the page", async () => {
	const collections = (actions: string[]) => ({
		path: ["suite", "agent", "documents"],
		module: "documents",
		via: "binding",
		scopes: [{ resourceKind: "documents.collection", actions }],
	});
	serve({
		installations: [
			installation({
				rootScopePath: "",
				installation: {
					...installation().installation,
					upgradeAvailable: true,
				},
				readiness: { ready: true, unmet: [] },
			}),
		],
	});
	server.use(
		http.post(rpc("InstallationService", "ReviewSolutionInstall"), () =>
			HttpResponse.json({
				orgId: "org-1",
				targetId: SUITE_TARGET,
				target: "suite",
				installationRole: "none",
				approval: { targetId: "suite", generation: "5", digest: "d" },
				approvedRoles: [{ name: "admin", reach: [collections(["read"])] }],
			}),
		),
		http.post("/host.installation.v1.OfferService/ReviewOffer", () =>
			HttpResponse.json({
				target: "suite",
				installationRole: "none",
				approval: { targetId: "suite", generation: "5", digest: "d" },
				installation: {
					id: SUITE_INSTALLATION,
					status: "STATUS_ACTIVE",
					upgradeAvailable: true,
					unreached: [
						"role user reaches nothing of model.profile:invoke through agent: no module agent reaches consumes it for a person",
					],
				},
				roles: [{ name: "admin", reach: [collections(["read", "create"])] }],
			}),
		),
		http.post("/host.installation.v1.InstallationService/ListRoleGrants", () =>
			HttpResponse.json({ grants: [] }),
		),
	);
	render();
	const added = await screen.findByRole("list", {
		name: "What the update adds for an admin",
	});
	expect(within(added).getByText("Create collections")).toBeTruthy();
	expect(within(added).queryByText("Read collections")).toBeNull();
	expect(
		screen.getByText(
			"A user can't use profiles through agent right now: agent no longer passes it on.",
		),
	).toBeTruthy();
	fireEvent.click(screen.getByRole("button", { name: "Review update" }));
	const dialog = await screen.findByRole("dialog");
	expect(within(dialog).getByText("Update suite")).toBeTruthy();
});

it("shows a refused installation read without retry or an empty claim", async () => {
	serve({ installations: [] });
	server.use(
		http.post(rpc("InstallationService", "ListOrganizationInstallations"), () =>
			HttpResponse.json(
				{ code: "permission_denied", message: "private backend diagnostic" },
				{ status: 403 },
			),
		),
	);
	render();
	expect(
		await screen.findByText(
			/permission to see this installation|Couldn't load this installation/,
		),
	).toBeTruthy();
	expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
	expect(
		screen.queryByText("This organization has no such installation"),
	).toBeNull();
	expect(screen.queryByText("private backend diagnostic")).toBeNull();
});

it("keeps recovery available after a temporary installation read failure", async () => {
	serve({ installations: [] });
	server.use(
		http.post(rpc("InstallationService", "ListOrganizationInstallations"), () =>
			HttpResponse.json(
				{ code: "unavailable", message: "private backend diagnostic" },
				{ status: 503 },
			),
		),
	);
	render();
	expect(
		await screen.findByText(
			/permission to see this installation|Couldn't load this installation/,
		),
	).toBeTruthy();
	serve({ installations: [] });
	fireEvent.click(screen.getByRole("button", { name: "Retry" }));
	expect(
		await screen.findByText("This organization has no such installation"),
	).toBeTruthy();
});

it("offers a signed candidate for review only on its installation setup", async () => {
	serve({ installations: [installation()] });
	const reads: unknown[] = [];
	server.use(
		http.post("/api/solution-apps", async ({ request }) => {
			reads.push(await request.json());
			return HttpResponse.json({
				installationId: SUITE_INSTALLATION,
				target: "suite",
				manager: true,
				protected: false,
				revision: 0,
				digest: "",
				availableDigest: "reviewed",
				installationRevision: 7,
				apps: [
					{
						name: "example",
						title: "Example",
						user: false,
						admin: false,
						suspended: false,
						actions: [],
					},
				],
				grants: [],
			});
		}),
	);
	render();
	expect(await screen.findByText("reviewed")).toBeTruthy();
	expect(reads).toEqual([
		{ kind: "inspect", installationId: SUITE_INSTALLATION },
	]);
});
