import {
	act,
	cleanup,
	fireEvent,
	screen,
	within,
} from "@testing-library/react";
import { delay, HttpResponse, http, type JsonBodyType } from "msw";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderInApp, rpc } from "@/test/container";
import { server } from "@/test/setup";
import { PlatformCataloguePage } from "./platform-catalogue-page";

afterEach(cleanup);

const notRecorded = (detail: string) => ({
	reason: "CATALOGUE_GAP_REASON_NOT_RECORDED",
	detail,
});
const notObserved = (detail: string) => ({
	reason: "CATALOGUE_GAP_REASON_NOT_OBSERVED",
	detail,
});
const approved = {
	authorizedRevision: "4",
	inventoryDigest: "sha256:aaa",
	memberBinding: "member",
	buildIncarnation: "3",
};

// What this host has today for every entry: each state's facts as gaps.
const unknownStates = {
	desired: {
		declaredRevisionGap: notRecorded("No applied presence document."),
		declaredReleaseGap: notRecorded("No applied presence document."),
	},
	authorized: { authorizationGap: notRecorded("No approval record.") },
	applied: { appliedRevisionGap: notRecorded("No applied generation.") },
	observed: {
		observedRevisionGap: notObserved("No cluster state."),
		observationFreshnessGap: notObserved("No cluster state."),
		observedExecutionGap: notObserved("No cluster state."),
		verdictGap: notObserved("No cluster state."),
	},
	withdrawing: {
		withdrawalStateGap: notRecorded("No withdrawal record."),
		credentialRevocationStateGap: notRecorded("No revocation record."),
	},
	retired: { retirementStateGap: notObserved("No retirement controller.") },
	buildSizeGap: notRecorded("Build size is codefly-dev/core#708."),
};

// observedAt is what dates an observation. A verdict that reports trouble is
// shown without it; the affirmative one is not, so each caller below states
// whether its observation carries a time.
function observedRunning(
	verdict: string,
	imageDigest: string,
	observedAt?: string,
) {
	return {
		observedRevisionGap: notObserved("No cluster state."),
		...(observedAt
			? { observedAt }
			: { observationFreshnessGap: notObserved("No cluster state.") }),
		observedExecution: {
			containerImageDigests: { "worker/worker": imageDigest },
			buildIncarnation: "3",
		},
		verdict,
	};
}

function solution(name: string, extra: Record<string, unknown>) {
	return {
		kind: "CATALOGUE_ENTRY_KIND_SOLUTION",
		name,
		publisher: `solution:${name}`,
		...unknownStates,
		registration: {
			solutionId: name,
			status: "SOLUTION_REGISTRATION_STATUS_ACTIVE",
		},
		...extra,
	};
}

const catalogue = {
	registryRevision: "12",
	entries: [
		{
			kind: "CATALOGUE_ENTRY_KIND_MODULE",
			name: "billing-module",
			publisherGap: notRecorded(
				"A composed module is known by its prefix alone.",
			),
			...unknownStates,
		},
		solution("drifted-solution", {
			authorized: {
				authorization: approved,
			},
			observed: observedRunning(
				"CATALOGUE_OBSERVED_VERDICT_RUNNING_DIFFERS",
				"sha256:bbb",
			),
			installations: [
				{
					installation: {
						id: "11111111-1111-1111-1111-111111111111",
						solutionIdentifier: "drifted-solution",
						createdAt: "2026-10-01T00:00:00Z",
					},
					orgName: "Acme",
					agentRelease: {
						publisher: "example",
						name: "drifted",
						version: "1.2.0",
					},
					revisionGap: notRecorded("No installation revision."),
					grantedTeams: [
						{
							grant: { id: "g1", scopePath: "root" },
							subjectLabel: "Finance Team",
							roleName: "Viewer",
						},
					],
					inheritedTeams: [
						{
							grant: { id: "g2", scopePath: "" },
							subjectLabel: "Everyone Team",
							roleName: "Viewer",
						},
					],
				},
			],
		}),
		solution("rogue-solution", {
			authorized: { notAuthorized: { detail: "Approval withdrawn." } },
			observed: observedRunning(
				"CATALOGUE_OBSERVED_VERDICT_RUNNING_UNAUTHORIZED",
				"sha256:aaa",
			),
		}),
		solution("steady-solution", {
			authorized: {
				authorization: approved,
			},
			observed: observedRunning(
				"CATALOGUE_OBSERVED_VERDICT_RUNNING_AUTHORIZED",
				"sha256:aaa",
				"2026-10-06T11:59:00Z",
			),
		}),
		// A response that contradicts itself: the approved execution reported
		// running, and no time the observation was made. The server will not send
		// this — it withholds the verdict at its read boundary — so if one arrives
		// it is a defect, and the page must not turn it into green.
		solution("undated-solution", {
			authorized: {
				authorization: approved,
			},
			observed: observedRunning(
				"CATALOGUE_OBSERVED_VERDICT_RUNNING_AUTHORIZED",
				"sha256:aaa",
			),
		}),
	],
};

function stateOf(name: string, state: string): HTMLElement {
	const row = screen.getByText(name).closest("tr");
	const cell = row?.querySelector<HTMLElement>(`[data-heading="${state}"]`);
	if (!cell) throw new Error(`no ${state} cell for ${name}`);
	return cell;
}

function serve(body: JsonBodyType) {
	server.use(
		http.post(rpc("PlatformAdminService", "ListPlatformCatalogue"), () =>
			HttpResponse.json(body),
		),
	);
}

describe("PlatformCataloguePage admin container", () => {
	it("shows one column per state the contract can fill, and none it cannot", async () => {
		serve(catalogue);
		renderInApp(<PlatformCataloguePage />);
		await screen.findByText("drifted-solution");
		for (const state of ["Requested", "Approved", "Deployed", "Observed"]) {
			expect(screen.getByRole("columnheader", { name: state })).toBeTruthy();
		}
		// A column that could only ever read "Not recorded" is not a column: it
		// reads as a deployment the operator failed to configure.
		for (const unbuilt of ["Withdrawing", "Retired", "Build size"]) {
			expect(screen.queryByRole("columnheader", { name: unbuilt })).toBeNull();
		}
	});

	it("tells running authorized, differing, running without authorization and unobserved apart", async () => {
		serve(catalogue);
		renderInApp(<PlatformCataloguePage />);
		await screen.findByText("drifted-solution");

		expect(
			within(stateOf("steady-solution", "Observed")).getByText(
				"Running authorized",
			),
		).toBeTruthy();
		expect(
			within(stateOf("drifted-solution", "Observed")).getByText(
				"Differs from authorized",
			),
		).toBeTruthy();
		expect(
			within(stateOf("rogue-solution", "Observed")).getByText(
				"Running without authorization",
			),
		).toBeTruthy();
		expect(
			within(stateOf("rogue-solution", "Approved")).getByText("Not authorized"),
		).toBeTruthy();

		// "Running authorized" beside an undated observation is the one cell an
		// operator reads and stops at, so it is never shown.
		const undated = stateOf("undated-solution", "Observed");
		expect(within(undated).queryByText("Running authorized")).toBeNull();
		expect(within(undated).getByText("Inconsistent")).toBeTruthy();

		const moduleObserved = stateOf("billing-module", "Observed");
		expect(
			within(moduleObserved).getAllByText("Not observed").length,
		).toBeGreaterThan(0);
		expect(within(moduleObserved).queryByText("Running authorized")).toBeNull();
		expect(
			within(stateOf("billing-module", "Approved")).getByText("Not recorded"),
		).toBeTruthy();
	});

	it("says what the host cannot state, and what would supply it", async () => {
		serve(catalogue);
		renderInApp(<PlatformCataloguePage />);
		await screen.findByText("drifted-solution");
		expect(
			screen.getByText("What this platform doesn't know yet"),
		).toBeTruthy();
		expect(screen.getByText("No approval record.")).toBeTruthy();
		// What nobody has built is said apart from what this host failed to learn.
		expect(screen.getByText("Not available on this platform yet")).toBeTruthy();
		expect(
			screen.getByText("Build size is codefly-dev/core#708."),
		).toBeTruthy();
		expect(screen.getByText("No withdrawal record.")).toBeTruthy();
	});

	it("opens an entry's installations: organization, agent release, exposed teams", async () => {
		serve(catalogue);
		renderInApp(<PlatformCataloguePage />);
		fireEvent.click(
			await screen.findByRole("button", {
				name: "Show the 1 organization using drifted-solution",
			}),
		);
		const installations = await screen.findByRole("dialog");
		expect(
			within(installations).getByText("Organizations using drifted-solution"),
		).toBeTruthy();
		for (const header of [
			"Organization",
			"Release in use",
			"Teams with access",
			"Installed on",
		]) {
			expect(
				within(installations).getByRole("columnheader", { name: header }),
			).toBeTruthy();
		}
		expect(within(installations).getByText("Acme")).toBeTruthy();
		expect(
			within(installations).getByText("example/drifted@1.2.0"),
		).toBeTruthy();
		// Granted here and inherited from above are listed apart, each named.
		const granted = within(installations)
			.getByText("Given access here")
			.closest<HTMLElement>('[data-slot="team-grants"]');
		const inherited = within(installations)
			.getByText("Access inherited from a wider grant")
			.closest<HTMLElement>('[data-slot="team-grants"]');
		if (!granted || !inherited) throw new Error("team groups missing");
		expect(within(granted).getByText("Finance Team")).toBeTruthy();
		expect(within(granted).queryByText("Everyone Team")).toBeNull();
		expect(within(inherited).getByText("Everyone Team")).toBeTruthy();
		expect(within(inherited).queryByText("Finance Team")).toBeNull();
		// The installation's own revision has no value case either, so the
		// expansion carries facts only.
		expect(within(installations).queryByText("Not recorded")).toBeNull();
	});

	it("says a refused read is refused, not that nothing is deployed", async () => {
		server.use(
			http.post(rpc("PlatformAdminService", "ListPlatformCatalogue"), () =>
				HttpResponse.json(
					{
						code: "permission_denied",
						message: "requires platform super_admin role",
					},
					{ status: 403 },
				),
			),
		);
		renderInApp(<PlatformCataloguePage />);
		const refusal = await screen.findByRole("alert");
		expect(refusal.textContent).toContain(
			"You don't have access to the catalogue",
		);
		// A missing role is not fixed by trying again: the page names who can
		// grant it, offers no retry, and never repeats the server's words.
		expect(refusal.textContent).toContain(
			"Ask a platform super administrator to give you access.",
		);
		expect(refusal.textContent).not.toContain("super_admin");
		expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
		expect(
			screen.queryByText("Nothing is deployed on this platform yet"),
		).toBeNull();
	});

	it("says a failed read failed, and offers to retry it", async () => {
		let healthy = false;
		server.use(
			http.post(rpc("PlatformAdminService", "ListPlatformCatalogue"), () =>
				healthy
					? HttpResponse.json(catalogue)
					: HttpResponse.json(
							{ code: "internal", message: "pq: connection reset" },
							{ status: 500 },
						),
			),
		);
		renderInApp(<PlatformCataloguePage />);
		const failure = await screen.findByRole("alert");
		expect(failure.textContent).toContain("The catalogue couldn't be loaded");
		expect(failure.textContent).not.toContain("connection reset");
		expect(
			screen.queryByText("Nothing is deployed on this platform yet"),
		).toBeNull();

		healthy = true;
		fireEvent.click(screen.getByRole("button", { name: "Retry" }));
		expect(await screen.findByText("drifted-solution")).toBeTruthy();
	});

	it("shows a loading table, never the empty state, while the read is in flight", async () => {
		server.use(
			http.post(
				rpc("PlatformAdminService", "ListPlatformCatalogue"),
				async () => {
					await delay(600);
					return HttpResponse.json(catalogue);
				},
			),
		);
		renderInApp(<PlatformCataloguePage />);
		expect(await screen.findByLabelText("Loading table")).toBeTruthy();
		expect(
			screen.queryByText("Nothing is deployed on this platform yet"),
		).toBeNull();
		expect(await screen.findByText("drifted-solution")).toBeTruthy();
	});

	it("says an empty platform is empty", async () => {
		serve({ entries: [], registryRevision: "0" });
		renderInApp(<PlatformCataloguePage />);
		expect(
			await screen.findByText("Nothing is deployed on this platform yet"),
		).toBeTruthy();
		expect(screen.queryByRole("table")).toBeNull();
	});
});

describe("solution groups in the catalogue", () => {
	it("regroups an open catalogue when a later declaration applies", async () => {
		let title = "Operations";
		server.use(
			http.post(rpc("PlatformAdminService", "ListPlatformCatalogue"), () =>
				HttpResponse.json({
					registryRevision: title === "Operations" ? "15" : "16",
					entries: [
						solution("headless-report", {
							registration: {
								solutionId: "headless-report",
								group: { id: "operations", title, order: 1 },
							},
							installations: [],
						}),
					],
				}),
			),
		);
		vi.useFakeTimers();
		try {
			const { client } = renderInApp(<PlatformCataloguePage />);
			await act(async () => {
				await vi.waitFor(() => expect(client.isFetching()).toBe(0));
				await vi.advanceTimersByTimeAsync(1);
			});
			expect(screen.queryByText("Operations")).toBeTruthy();
			title = "Research";
			await act(async () => {
				await vi.advanceTimersByTimeAsync(15_000);
				await vi.waitFor(() => expect(client.isFetching()).toBe(0));
				await vi.advanceTimersByTimeAsync(1);
			});
			expect(screen.queryByText("Research")).toBeTruthy();
			expect(screen.queryByText("Operations")).toBeNull();
			expect(screen.getByText("headless-report")).toBeTruthy();
		} finally {
			cleanup();
			vi.useRealTimers();
		}
	});

	it("groups a headless solution without introducing group install or access actions", async () => {
		server.use(
			http.post(rpc("PlatformAdminService", "ListPlatformCatalogue"), () =>
				HttpResponse.json({
					registryRevision: "15",
					entries: [
						solution("headless-report", {
							registration: {
								solutionId: "headless-report",
								group: { id: "operations", title: "Operations", order: 1 },
							},
							installations: [],
						}),
						solution("ungrouped-report", { installations: [] }),
					],
				}),
			),
		);
		renderInApp(<PlatformCataloguePage />);
		expect(await screen.findByText("Operations")).toBeTruthy();
		expect(screen.getByText("headless-report")).toBeTruthy();
		expect(screen.getByText("Modules and other solutions")).toBeTruthy();
		expect(
			screen.queryByRole("button", {
				name: /install.*operations|grant.*operations/i,
			}),
		).toBeNull();
	});
});

it("shows the module's own counts and consumers across catalogue groups", async () => {
	const { buildSizeGap: _gap, ...states } = unknownStates;
	serve({
		registryRevision: "12",
		entries: [
			{
				...states,
				kind: "CATALOGUE_ENTRY_KIND_MODULE",
				name: "billing",
				principal: "ledger",
				buildSize: { handwritten: "301", tests: "57", generated: "8" },
			},
			solution("expenses", {
				principal: "expense-principal",
				dependencies: ["ledger"],
			}),
		],
	});
	renderInApp(<PlatformCataloguePage />);
	fireEvent.click(
		await screen.findByRole("button", { name: "Dependency graph for billing" }),
	);
	const dialog = within(await screen.findByRole("dialog"));
	expect(dialog.getByText("Used by expenses")).toBeTruthy();
	expect(
		dialog.getByText("301 handwritten · 57 test · 8 generated lines"),
	).toBeTruthy();
});
