import {
	cleanup,
	fireEvent,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { TeamInstallationAccess } from "@/features/teams/ui/team-installation-access";
import { setToken } from "@/lib/connect/token-store";
import { renderInApp, rpc } from "@/test/container";
import { server } from "@/test/setup";
import { SolutionApps } from "../SolutionApps";
import { SolutionLivePage } from "../SolutionLivePage";
import type { AppAccess, AppRequest } from "../solution-apps";

const auth = vi.hoisted(() => ({
	organizationId: "org",
	authority: "person",
	sessionRead: "confirmed",
	impersonation: { isImpersonating: false },
	castTeamId: "",
	roleView: [] as string[],
}));
vi.mock("@/lib/auth", () => ({ useAuth: () => auth }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
vi.mock("../SolutionsMenu", () => ({
	useRegisteredSolutions: () => [{ id: "suite", nav: { title: "Suite" } }],
	useRegisteredSolutionsRead: () => "read",
}));

const installationId = "inst-1";
const version = { installationId, revision: 3, digest: "approved" };
const action = { label: "Read items", operation: "item.read" };
const app = {
	name: "example",
	title: "Example",
	admin: false,
	user: true,
	suspended: false,
	actions: [action],
};
const grant = { app: "example", team: "team-1", role: "user" as const };
const access: AppAccess = {
	installationRevision: 8,
	...version,
	target: "suite",
	manager: false,
	protected: true,
	apps: [app],
	grants: [],
};
const requests: AppRequest[] = [];
const viewer = (
	<SolutionApps installationId={installationId} surface={{ kind: "viewer" }} />
);
const setup = (
	<SolutionApps installationId={installationId} surface={{ kind: "setup" }} />
);
const live = (
	<SolutionLivePage kind="solution" id="suite">
		Legacy workspace
	</SolutionLivePage>
);

function serve(answer: (q: AppRequest) => Response) {
	server.use(
		http.post("/api/solution-apps", async ({ request }) => {
			const q = (await request.json()) as AppRequest;
			requests.push(q);
			if (
				request.headers.get("authorization") !== "Bearer viewer-secret" ||
				request.headers.get("content-type") !== "application/json"
			)
				return HttpResponse.json({ error: "credentials" }, { status: 401 });
			return answer(q);
		}),
	);
}

beforeEach(() => {
	setToken("viewer-secret");
	requests.length = 0;
	server.use(
		http.get("/api/solutions/suite/installation", () =>
			HttpResponse.json({ installationId }),
		),
		http.post(rpc("TeamService", "ListTeams"), () =>
			HttpResponse.json({
				teams: [{ id: "team-1", name: "Example team", orgId: "org" }],
			}),
		),
		http.post("/host.installation.v1.InstallationService/ListRoleGrants", () =>
			HttpResponse.json({ grants: [] }),
		),
	);
});
afterEach(() => {
	cleanup();
	setToken(null);
	auth.authority = "person";
	auth.castTeamId = "";
	auth.roleView = [];
	auth.impersonation.isImpersonating = false;
});

async function click(name: string) {
	fireEvent.click(await screen.findByRole("button", { name }));
}
async function confirm(name: string) {
	const dialog = await screen.findByRole("alertdialog");
	fireEvent.click(within(dialog).getByRole("button", { name }));
}

it("withholds the legacy workspace, binds only the selected app and discards the batch on use", async () => {
	const other = { ...app, name: "other", title: "Other" };
	let opens = 0;
	serve((q) => {
		if (q.kind === "run") return HttpResponse.json({ items: ["<img>"] });
		if (q.kind === "open")
			return HttpResponse.json({
				...access,
				apps: [
					other,
					{ ...app, actions: [{ ...action, ticket: `once-${++opens}` }] },
				],
			});
		return HttpResponse.json({ ...access, apps: [other, app] });
	});
	const mounted = renderInApp(live);
	expect(screen.queryByText("Legacy workspace")).toBeNull();
	await click("Open Example");
	const button = await screen.findByRole("button", { name: "Read items" });
	expect(mounted.container.textContent).not.toContain("once-1");
	fireEvent.click(button);
	fireEvent.click(button);
	await screen.findByText(/<img>/);
	expect(mounted.container.querySelector("img")).toBeNull();
	expect(screen.queryByText("Legacy workspace")).toBeNull();
	expect(screen.queryByText("Read items")).toBeNull();
	expect(requests).toEqual([
		{ kind: "inspect", installationId },
		{ kind: "open", installationId, app: app.name },
		{
			kind: "run",
			...version,
			app: app.name,
			operation: action.operation,
			ticket: "once-1",
		},
	]);
	await click("Open Example");
	await click("Read items");
	await waitFor(() =>
		expect(requests.at(-1)).toMatchObject({ ticket: "once-2" }),
	);
});

it.each([
	[404, false],
	[404, true],
	[403, false],
	[503, false],
] as const)(
	"only an explicit ordinary inspect miss opens the legacy workspace (%i, marked %s)",
	async (status, marked) => {
		serve(() =>
			HttpResponse.json(
				{ error: "private" },
				{
					status,
					headers: marked
						? { "X-Codefly-App-Access": "ordinary/v1" }
						: undefined,
				},
			),
		);
		renderInApp(live);
		if (marked)
			expect(await screen.findByText("Legacy workspace")).toBeTruthy();
		else {
			expect((await screen.findByRole("alert")).textContent).not.toContain(
				"private",
			);
			expect(screen.queryByText("Legacy workspace")).toBeNull();
		}
	},
);

it("previews the reviewed digest without switching, then explicitly activates at revision zero", async () => {
	const preview = {
		...access,
		manager: true,
		protected: false,
		revision: 0,
		digest: "",
		availableDigest: "candidate",
		apps: [{ ...app, user: false }],
	};
	serve((q) =>
		HttpResponse.json(
			q.kind === "inspect" ? preview : { ...access, manager: true },
		),
	);
	renderInApp(setup);
	await click("Activate protection");
	expect(screen.getByRole("alertdialog").textContent).toContain("candidate");
	expect(screen.getByRole("alertdialog").textContent).toContain(
		"No members are added",
	);
	expect(screen.getByText("suite.example.user")).toBeTruthy();
	expect(screen.getByText("suite.example.admin")).toBeTruthy();
	expect(requests).toHaveLength(1);
	await confirm("Activate protection");
	const link = await screen.findByRole("link", { name: "View my apps" });
	expect(link.getAttribute("href")).toBe("/solution-apps/inst-1");
	expect(requests[1]).toEqual({
		kind: "activate",
		installationRevision: 8,
		installationId,
		revision: 0,
		digest: "candidate",
	});
});

it("reviews a changed release with no old actions and confirms the current revision", async () => {
	serve((q) =>
		HttpResponse.json(
			q.kind === "inspect"
				? {
						...access,
						manager: true,
						availableDigest: "replacement",
						apps: [{ ...app, user: false }],
					}
				: { ...access, manager: true, revision: 4, digest: "replacement" },
		),
	);
	renderInApp(setup);
	await click("Approve new release");
	const dialog = screen.getByRole("alertdialog");
	expect(dialog.textContent).toContain("removes all existing app grants");
	expect(screen.queryByRole("button", { name: "Open Example" })).toBeNull();
	await confirm("Approve new release");
	await waitFor(() =>
		expect(requests[1]).toEqual({
			kind: "activate",
			installationRevision: 8,
			installationId,
			revision: 3,
			digest: "replacement",
		}),
	);
});

it("uses the installation team picker, warns about missing roles and refuses stale grants without retry", async () => {
	serve((q) =>
		q.kind === "inspect"
			? HttpResponse.json({ ...access, manager: true })
			: HttpResponse.json({ error: "conflict" }, { status: 409 }),
	);
	renderInApp(setup);
	for (const [name, option] of [
		["Role", "user"],
		["Team", "Team Example team"],
	]) {
		const control = await screen.findByRole("combobox", { name });
		await waitFor(() =>
			expect((control as HTMLButtonElement).disabled).toBe(false),
		);
		fireEvent.click(control);
		const item = await screen.findByRole("option", { name: option });
		fireEvent.pointerDown(item, { pointerType: "mouse" });
		fireEvent.click(item);
	}
	await click("Review app grant");
	expect(screen.getByRole("alertdialog").textContent).toContain(
		"no direct installation role",
	);
	await confirm("Grant Example user to Example team");
	expect((await screen.findByRole("alert")).textContent).toContain(
		"current revision",
	);
	expect(requests).toEqual([
		{ kind: "inspect", installationId },
		{ kind: "grant", ...version, ...grant },
	]);
	expect(screen.queryByRole("combobox")).toBeNull();
	await click("Refresh apps");
	expect(
		await screen.findByRole("button", { name: "Review app grant" }),
	).toBeTruthy();
	expect(requests.at(-1)?.kind).toBe("inspect");
});

it("shows only this team's grants and revokes with the inspected revision", async () => {
	server.use(
		http.post("/host.installation.v1.InstallationService/List", () =>
			HttpResponse.json({
				installations: [
					{
						id: installationId,
						principalId: "principal",
						status: "STATUS_ACTIVE",
						target: "suite",
					},
				],
			}),
		),
	);
	serve((q) =>
		HttpResponse.json({
			...access,
			manager: true,
			grants: q.kind === "inspect" ? [grant, { ...grant, team: "team-2" }] : [],
		}),
	);
	renderInApp(
		<TeamInstallationAccess
			orgId="org"
			teamId="team-1"
			teamName="Example team"
		/>,
	);
	await click("Revoke user");
	expect(screen.queryByText("team-2")).toBeNull();
	expect(screen.getByText("suite.example.user")).toBeTruthy();
	await confirm("Revoke Example user from Example team");
	expect(
		await screen.findByText("This team has no role on this app."),
	).toBeTruthy();
	expect(requests[1]).toEqual({ kind: "revoke", ...version, ...grant });
});

it("an app admin can inspect and suspend only their own app, without read, grant or restore", async () => {
	serve((q) =>
		HttpResponse.json({
			...access,
			grants: [grant],
			apps: [
				{ ...app, admin: true, user: false, suspended: q.kind === "suspend" },
				{ ...app, name: "other", title: "Other" },
			],
		}),
	);
	renderInApp(viewer);
	expect(await screen.findByText("team-1")).toBeTruthy();
	expect(screen.queryByText("Open Example")).toBeNull();
	expect(screen.queryByText("Suspend Other")).toBeNull();
	expect(screen.queryByText("Revoke user")).toBeNull();
	expect(screen.queryByRole("combobox")).toBeNull();
	await click("Suspend Example");
	await confirm("Suspend Example");
	await screen.findByText("Suspended");
	expect(screen.queryByText("Resume Example")).toBeNull();
	expect(requests[1]).toEqual({ kind: "suspend", ...version, app: app.name });
});

it("only a manager can resume from setup", async () => {
	serve(() =>
		HttpResponse.json({
			...access,
			manager: true,
			apps: [{ ...app, suspended: true }],
		}),
	);
	renderInApp(setup);
	await click("Resume Example");
	await confirm("Resume Example");
	await waitFor(() =>
		expect(requests[1]).toEqual({ kind: "resume", ...version, app: app.name }),
	);
});

it.each(["cast", "role", "impersonation"])(
	"disables access changes during %s",
	async (kind) => {
		if (kind === "cast") auth.castTeamId = "team-1";
		if (kind === "role") auth.roleView = ["user"];
		if (kind === "impersonation") auth.impersonation.isImpersonating = true;
		serve(() => HttpResponse.json({ ...access, manager: true }));
		renderInApp(setup);
		await screen.findByText(/own confirmed session/);
		expect(screen.queryByText("Suspend Example")).toBeNull();
		expect(screen.queryByRole("combobox")).toBeNull();
	},
);

it("withholds unticketed actions and discards an open view on an authority change", async () => {
	serve((q) => {
		if (auth.authority !== "person")
			return HttpResponse.json({ error: "denied" }, { status: 403 });
		if (q.kind !== "open") return HttpResponse.json(access);
		return HttpResponse.json({
			...access,
			apps: [
				{
					...app,
					actions: [
						{ ...action, ticket: "fresh" },
						{ label: "Other action", operation: "other.read" },
					],
				},
			],
		});
	});
	const page = () => (
		<SolutionApps
			installationId={installationId}
			surface={{ kind: "viewer" }}
		/>
	);
	const mounted = renderInApp(page());
	await click("Open Example");
	const read = await screen.findByRole("button", { name: "Read items" });
	expect(screen.queryByText("Other action")).toBeNull();
	auth.authority = "other";
	mounted.rerender(page());
	expect(screen.queryByText("Read items")).toBeNull();
	fireEvent.click(read);
	await screen.findByRole("alert");
	expect(requests.map((q) => q.kind)).toEqual(["inspect", "open", "inspect"]);
});

it("leaves an ordinary signed candidate on the existing page without activating it", async () => {
	serve(() =>
		HttpResponse.json({
			...access,
			protected: false,
			manager: true,
			revision: 0,
			digest: "",
			availableDigest: "candidate",
			apps: [{ ...app, user: false }],
		}),
	);
	renderInApp(live);
	await screen.findByText("Legacy workspace");
	expect(requests).toEqual([{ kind: "inspect", installationId }]);
	expect(screen.queryByText("Activate protection")).toBeNull();
});

it("allows the installation manager to restore from the signed-in link without a user grant", async () => {
	serve(() =>
		HttpResponse.json({
			...access,
			manager: true,
			apps: [{ ...app, user: false, suspended: true }],
		}),
	);
	renderInApp(viewer);
	await click("Resume Example");
	expect(screen.queryByText("Open Example")).toBeNull();
	await confirm("Resume Example");
	await waitFor(() =>
		expect(requests[1]).toEqual({ kind: "resume", ...version, app: app.name }),
	);
});

it("shows delayed progress and keeps the workspace unmounted during inspection", async () => {
	let finish!: (value: Response) => void;
	const pending = new Promise<Response>((resolve) => {
		finish = resolve;
	});
	server.use(http.post("/api/solution-apps", () => pending));
	renderInApp(live);
	expect(screen.queryByRole("status")).toBeNull();
	await screen.findByRole("status", { name: "Checking app access" });
	expect(screen.queryByText("Legacy workspace")).toBeNull();
	finish(HttpResponse.json(access));
	expect(
		await screen.findByRole("button", { name: "Open Example" }),
	).toBeTruthy();
});

it("never retries an action under another bearer after a 401", async () => {
	serve((q) => {
		if (q.kind === "run")
			return HttpResponse.json({ error: "private" }, { status: 401 });
		if (q.kind !== "open") return HttpResponse.json(access);
		return HttpResponse.json({
			...access,
			apps: [{ ...app, actions: [{ ...action, ticket: "once" }] }],
		});
	});
	renderInApp(viewer);
	await click("Open Example");
	await click("Read items");
	expect((await screen.findByRole("alert")).textContent).toContain(
		"Sign in again",
	);
	expect(screen.queryByText("Read items")).toBeNull();
	expect(requests.map((q) => q.kind)).toEqual(["inspect", "open", "run"]);
});
