import {
	cleanup,
	fireEvent,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renderInApp, rpc } from "@/test/container";
import { server } from "@/test/setup";
import { TeamDetailsPage } from "./team-details-page";

const auth = vi.hoisted(() => ({
	organizationId: "org-example",
	user: { id: "user-example" },
	orgRole: "member",
	platformRole: undefined as string | undefined,
}));
vi.mock("@/lib/auth", () => ({ useAuth: () => auth }));
// The team page's "View as this team" lands where the team starts.
vi.mock("next/navigation", () => ({
	usePathname: () => "/admin/teams/team-1",
	useRouter: () => ({ push: vi.fn() }),
}));
let role = 1;
let removed = false;
const team = {
	id: "team-example",
	orgId: "org-example",
	name: "Example team",
	description: "Our shared work",
};
beforeEach(() => {
	role = 1;
	removed = false;
	auth.orgRole = "member";
	auth.platformRole = undefined;
	server.use(
		http.post(rpc("PermissionService", "ListRoleAssignments"), () =>
			HttpResponse.json({ assignments: [] }),
		),
		http.post(rpc("TeamService", "ListTeams"), () =>
			HttpResponse.json({ teams: [team] }),
		),
		http.post(
			"/host.installation.v1.InstallationService/List",
			() => HttpResponse.json({ installations: [] }),
		),
		http.get("/api/solutions", () =>
			HttpResponse.json({ solutions: [] }),
		),
		http.post(rpc("TeamService", "ListMembers"), () =>
			HttpResponse.json({
				members: removed
					? []
					: [
							{
								teamId: team.id,
								userId: auth.user.id,
								userEmail: "jane@example.com",
								role,
							},
						],
			}),
		),
	);
});
afterEach(cleanup);

describe("team details", () => {
	it("shows the roster, named role, and read-only member access", async () => {
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		expect(
			await screen.findByRole("heading", { name: "Example team" }),
		).toBeTruthy();
		expect(
			await screen.findByText("You are not a team administrator."),
		).toBeTruthy();
		expect(screen.getByText("jane@example.com")).toBeTruthy();
		expect(screen.getByText("Team member")).toBeTruthy();
		expect(screen.queryByRole("button", { name: "Edit team" })).toBeNull();
		expect(screen.queryByRole("button", { name: "Add member" })).toBeNull();
		expect(screen.queryByText(team.id)).toBeNull();
	});
	it("offers to act as the team to whoever reads the page: the host decides who may, not the page", async () => {
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		const section = await screen.findByRole("region", {
			name: "View as this team",
		});
		expect(
			within(section).getByRole("button", { name: "View as this team" }),
		).toBeTruthy();
	});
	it("lets a team admin manage members without organization-admin status", async () => {
		role = 2;
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		expect(
			await screen.findByText("You are a team administrator."),
		).toBeTruthy();
		expect(screen.getByRole("button", { name: "Edit team" })).toBeTruthy();
		expect(screen.getByRole("button", { name: "Add member" })).toBeTruthy();
	});
	it("distinguishes organization admin access from a team-admin membership", async () => {
		auth.orgRole = "owner";
		removed = true;
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		expect(await screen.findByText("Not a team member")).toBeTruthy();
		expect(
			screen.getByText(
				"Your organization admin access allows you to manage this team.",
			),
		).toBeTruthy();
		expect(screen.getByRole("button", { name: "Add member" })).toBeTruthy();
	});
	it("confirms a role change and refreshes the roster with the new role", async () => {
		auth.orgRole = "owner";
		let body: unknown;
		server.use(
			http.post(rpc("TeamService", "AddMember"), async ({ request }) => {
				body = await request.json();
				role = 2;
				return HttpResponse.json({});
			}),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		fireEvent.click(
			await screen.findByRole("button", {
				name: "Make admin: jane@example.com",
			}),
		);
		expect(body).toBeUndefined();
		fireEvent.click(
			within(await screen.findByRole("dialog")).getByRole("button", {
				name: "Change role",
			}),
		);
		await screen.findByText("Team admin");
		expect(body).toEqual({
			teamId: team.id,
			userId: auth.user.id,
			role: "TEAM_ROLE_ADMIN",
		});
	});
	it("requires confirmation before removal and updates the roster", async () => {
		auth.orgRole = "owner";
		const remove = vi.fn(() => {
			removed = true;
			return HttpResponse.json({});
		});
		server.use(http.post(rpc("TeamService", "RemoveMember"), remove));
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		fireEvent.click(
			await screen.findByRole("button", { name: "Remove jane@example.com" }),
		);
		expect(remove).not.toHaveBeenCalled();
		fireEvent.click(
			within(await screen.findByRole("dialog")).getByRole("button", {
				name: "Remove member",
			}),
		);
		await screen.findByText("No members in this team yet. Add an organization member above to get started.");
		expect(remove).toHaveBeenCalledOnce();
	});
	it("keeps failed changes visible in the dialog and preserves the roster", async () => {
		auth.orgRole = "owner";
		server.use(
			http.post(rpc("TeamService", "RemoveMember"), () =>
				HttpResponse.json(
					{
						code: "permission_denied",
						message: "Access changed. Refresh and try again.",
					},
					{ status: 403 },
				),
			),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		fireEvent.click(
			await screen.findByRole("button", { name: "Remove jane@example.com" }),
		);
		const dialog = await screen.findByRole("dialog");
		fireEvent.click(
			within(dialog).getByRole("button", { name: "Remove member" }),
		);
		expect((await within(dialog).findByRole("alert")).textContent).toContain(
			"Ask your organization administrator for access.",
		);
	});
	it("does not load a roster for a team outside the selected organization", async () => {
		const roster = vi.fn(() => HttpResponse.json({ members: [] }));
		server.use(http.post(rpc("TeamService", "ListMembers"), roster));
		renderInApp(<TeamDetailsPage teamId="another-team" />);
		await screen.findByText("Team unavailable");
		expect(roster).not.toHaveBeenCalled();
	});
	it("adds a new member and shows them in the roster", async () => {
		auth.orgRole = "owner";
		// The roster handler below shadows the beforeEach one, so the empty
		// roster comes from `added` being null rather than from `removed`.
		let added: { userId: string; userEmail: string } | null = null;
		server.use(
			http.post(rpc("OrganizationService", "ListMembers"), () =>
				HttpResponse.json({
					members: [{ userId: "user-new", userEmail: "newbie@example.com" }],
				}),
			),
			http.post(rpc("TeamService", "AddMember"), async ({ request }) => {
				const body = (await request.json()) as { userId: string };
				added = { userId: body.userId, userEmail: "newbie@example.com" };
				return HttpResponse.json({});
			}),
			http.post(rpc("TeamService", "ListMembers"), () =>
				HttpResponse.json({
					members: added
						? [
								{
									teamId: team.id,
									userId: added.userId,
									userEmail: added.userEmail,
									role: 1,
								},
							]
						: [],
				}),
			),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		expect(
			await screen.findByText("No members in this team yet. Add an organization member above to get started."),
		).toBeTruthy();
		fireEvent.change(screen.getByPlaceholderText("Search members by email…"), {
			target: { value: "newbie" },
		});
		fireEvent.click(
			await screen.findByRole("option", { name: "newbie@example.com" }),
		);
		fireEvent.click(screen.getByRole("button", { name: "Add member" }));
		// The mutation has to reach the service before the roster can refetch;
		// waiting on the button proves nothing, it is there throughout.
		await waitFor(() => expect(added).not.toBeNull());
		expect(await screen.findByText("newbie@example.com")).toBeTruthy();
		expect(screen.getByText("Members (1)")).toBeTruthy();
	});
	it("does not mistake a roster failure for an empty team or grant management controls", async () => {
		auth.orgRole = "owner";
		server.use(
			http.post(rpc("TeamService", "ListMembers"), () =>
				HttpResponse.json(
					{ code: "unavailable", message: "Unavailable" },
					{ status: 503 },
				),
			),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		// An unreachable roster says the read did not complete, and says so about
		// the roster rather than leaving the reader to infer an empty team.
		await waitFor(() =>
			expect(screen.getByRole("alert").textContent).toContain(
				"Couldn't load this team's members, so whether there are any is unknown",
			),
		);
		expect(screen.queryByRole("button", { name: "Edit team" })).toBeNull();
	});
	it("says a refused roster is refused, not that the team is empty", async () => {
		auth.orgRole = "owner";
		server.use(
			http.post(rpc("TeamService", "ListMembers"), () =>
				HttpResponse.json(
					{ code: "permission_denied", message: "not a member of this team" },
					{ status: 403 },
				),
			),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		// The distinction the empty state has to carry: a denied read and an empty
		// team are different facts, and only one of them is about the team.
		await waitFor(() =>
			expect(screen.getByRole("alert").textContent).toContain(
				"You don't have permission to see this team's members",
			),
		);
		expect(screen.queryByText("No members in this team yet. Add an organization member above to get started.")).toBeNull();
	});
});

const HOST = "http://localhost:3000/host.installation.v1.InstallationService";

describe("access through solutions and module pages", () => {
	// Listing an organization's installations is an administrator's read; a
	// member allowed onto the team page was shown an alert for it.
	it("is left out for a member, who never reads the installations", async () => {
		let listed = false;
		server.use(
			http.post(`${HOST}/List`, () => {
				listed = true;
				return HttpResponse.json({}, { status: 403 });
			}),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		await screen.findByText("Example team");
		expect(
			screen.queryByText("Access through solutions and module pages"),
		).toBeNull();
		expect(listed).toBe(false);
	});

	// While an installation's grants were on their way the section said the
	// team held no role on anything: the claim the section exists to correct.
	it("says nothing about holdings until every installation's grants are read", async () => {
		auth.orgRole = "admin";
		let answer: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			answer = resolve;
		});
		server.use(
			http.post(`${HOST}/List`, () =>
				HttpResponse.json({
					installations: [
						{ id: "inst-1", target: "expenses", status: "STATUS_ACTIVE" },
					],
				}),
			),
			http.post(`${HOST}/ListRoleGrants`, async () => {
				await gate;
				return HttpResponse.json({
					grants: [{ role: "admin", teamId: team.id }],
				});
			}),
		);
		renderInApp(<TeamDetailsPage teamId={team.id} />);
		await screen.findByText("Access through solutions and module pages");
		await screen.findByText("Loading what this team can use");
		expect(
			screen.queryByText(/holds no role on any solution or module page/),
		).toBeNull();
		answer();
		expect(await screen.findByText("expenses: admin")).toBeTruthy();
	});
});
