import { create } from "@bufbuild/protobuf";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import {
	AvailableSolutionSchema,
	ReviewedSolutionInstallSchema,
} from "@/gen/saas/accounts/v1/installations_pb";
import { CatalogueEntrySchema } from "@/gen/saas/accounts/v1/platform_admin_pb";
import {
	catalogueSources,
	dependencyGraph,
	offeredSources,
	reviewSources,
} from "@/shared/lib/reuse-graph";
import { ReuseGraph } from "./reuse-graph";

afterEach(cleanup);
const lines = (n: number) => ({
	handwritten: BigInt(n),
	tests: BigInt(2),
	generated: BigInt(11),
});

it("counts shared modules once and excludes optional modules from the install", () => {
	const review = create(ReviewedSolutionInstallSchema, {
		target: "Desk",
		principal: "desk",
		sourceLines: lines(20),
		modules: [
			{
				principal: "files",
				required: true,
				reachedFrom: ["desk"],
				sourceLines: lines(25),
			},
			{
				principal: "chat",
				required: true,
				reachedFrom: ["desk"],
				sourceLines: lines(15),
			},
			{
				principal: "model",
				required: true,
				reachedFrom: ["files", "chat"],
				sourceLines: lines(40),
				reuseInstallationId: "existing",
			},
			{
				principal: "notes",
				required: false,
				reachedFrom: ["desk"],
				sourceLines: lines(300),
			},
		],
	});
	const sources = reviewSources(review);
	const graph = dependencyGraph(sources);
	expect(graph.moduleLines).toBe(BigInt(80));
	expect(graph.generated).toBe(BigInt(44));
	expect(graph.tests).toBe(BigInt(8));
	render(<ReuseGraph kind="solution" sources={sources} />);
	expect(screen.getByText("80%")).toBeTruthy();
	fireEvent.click(screen.getByRole("button", { name: /model/ }));
	expect(screen.getByText("Used by files, chat")).toBeTruthy();
	expect(
		screen.getByText("Already installed in this organization."),
	).toBeTruthy();
	expect(
		screen.getByText("40 handwritten · 2 test · 11 generated lines"),
	).toBeTruthy();
});

it("keeps a real zero distinct from a missing measurement and hides partial percentages", () => {
	const sources = reviewSources(
		create(ReviewedSolutionInstallSchema, {
			target: "Desk",
			principal: "desk",
			sourceLines: lines(0),
			modules: [{ principal: "files", required: true, reachedFrom: ["desk"] }],
		}),
	);
	render(<ReuseGraph sources={sources} kind="solution" />);
	expect(screen.getByText("0 lines")).toBeTruthy();
	expect(screen.getByText("Unmeasured")).toBeTruthy();
	expect(screen.getByText(/1 of 2 measured/)).toBeTruthy();
	expect(screen.queryByText(/%/)).toBeNull();
});

it("traces a cycle in the platform catalogue and reports other consumers", () => {
	const entry = (name: string, dependencies: string[]) =>
		create(CatalogueEntrySchema, {
			principal: name,
			name,
			dependencies,
			buildSizeValue: { case: "buildSize", value: lines(10) },
		});
	const root = entry("files", ["scan", "scan"]);
	const graph = catalogueSources(root, [
		root,
		entry("scan", ["files"]),
		entry("Desk", ["files"]),
	]);
	expect(graph.usedBy).toEqual(["Desk", "scan"]);
	expect(graph.sources.map((s) => s.id)).toEqual(["files", "scan"]);
	expect(dependencyGraph(graph.sources).moduleLines).toBe(BigInt(10));
});

it("refuses to attribute an ambiguous or invisible module's size in an organization", () => {
	const root = create(AvailableSolutionSchema, {
		principal: "a",
		routeAlias: "A",
		dependencies: ["b", "c"],
		sourceLines: lines(1),
	});
	const duplicate = create(AvailableSolutionSchema, {
		principal: "b",
		sourceLines: lines(10),
	});
	const { sources } = offeredSources(root, [root, duplicate, duplicate]);
	expect(dependencyGraph(sources).missing).toBe(2);
	expect(dependencyGraph(sources).moduleLines).toBeUndefined();
});
