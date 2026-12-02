import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { dashboard, metric } from "../../model/schema";
import {
	createMemoryDashboardLibrary,
	type DashboardLibrary,
} from "../dashboard-library";
import { useDashboardLibrary } from "../use-dashboard-library";

const specA = dashboard({
	title: "A",
	metrics: [metric({ title: "Top", groupBy: "event_type", chart: "bar" })],
});

function fixtures() {
	let tick = 0;
	let n = 0;
	return {
		now: () => `2026-08-31T00:00:${String(tick++).padStart(2, "0")}.000Z`,
		newId: () => `id-${++n}`,
	};
}

function mount(library: DashboardLibrary) {
	return renderHook(() => useDashboardLibrary("dashboard:hook-test", library));
}

describe("useDashboardLibrary", () => {
	it("loads an existing collection, newest first", async () => {
		const library = createMemoryDashboardLibrary([], fixtures());
		const first = await library.create({ name: "First", spec: specA });
		const second = await library.create({ name: "Second", spec: specA });

		const { result } = mount(library);
		await waitFor(() => expect(result.current.records).toHaveLength(2));
		expect(result.current.records.map((r) => r.id)).toEqual([
			second.id,
			first.id,
		]);
	});

	it("creates, renames, shares, duplicates, and removes", async () => {
		const library = createMemoryDashboardLibrary([], fixtures());
		const { result } = mount(library);

		let created!: { id: string };
		await act(async () => {
			created = await result.current.create({ name: "One", spec: specA });
		});
		await waitFor(() => expect(result.current.records).toHaveLength(1));

		await act(async () => {
			await result.current.rename(created.id, "Renamed");
		});
		await waitFor(() => expect(result.current.records[0].name).toBe("Renamed"));

		await act(async () => {
			await result.current.setVisibility(created.id, "org");
		});
		await waitFor(() =>
			expect(result.current.records[0].visibility).toBe("org"),
		);

		await act(async () => {
			await result.current.duplicate(created.id);
		});
		await waitFor(() => expect(result.current.records).toHaveLength(2));
		const copy = result.current.records.find(
			(r) => r.name === "Renamed (copy)",
		);
		expect(copy?.visibility).toBe("private");

		await act(async () => {
			await result.current.remove(created.id);
		});
		await waitFor(() => expect(result.current.records).toHaveLength(1));
	});

	it("resolves null when duplicating a missing dashboard", async () => {
		const library = createMemoryDashboardLibrary([], fixtures());
		const { result } = mount(library);
		let copy: unknown;
		await act(async () => {
			copy = await result.current.duplicate("missing");
		});
		expect(copy).toBeNull();
	});

	it("surfaces a failed create through error and rejects the caller", async () => {
		const failing: DashboardLibrary = {
			...createMemoryDashboardLibrary([], fixtures()),
			create() {
				throw new Error("quota exceeded");
			},
		};
		const { result } = mount(failing);

		let rejected = false;
		await act(async () => {
			await result.current.create({ name: "One", spec: specA }).catch(() => {
				rejected = true;
			});
		});

		expect(rejected).toBe(true);
		await waitFor(() =>
			expect(result.current.error?.message).toBe("quota exceeded"),
		);
	});

	it("surfaces a failed rename through error without rejecting the caller", async () => {
		const failing: DashboardLibrary = {
			...createMemoryDashboardLibrary([], fixtures()),
			update() {
				throw new Error("record gone");
			},
		};
		const { result } = mount(failing);

		// The fire-and-forget caller (a void-invoked handler) must not see a
		// rejection; the failure lands on `error` instead.
		await act(async () => {
			await result.current.rename("id", "New name");
		});

		await waitFor(() =>
			expect(result.current.error?.message).toBe("record gone"),
		);
	});

	it("shows another library as unread, never as the previous library's records", async () => {
		// The view is of one library. Swapping the library used to reset the
		// fields one render late, so the first render after the swap handed the
		// caller the previous library's records as the new one's.
		const first = createMemoryDashboardLibrary([], fixtures());
		await first.create({ name: "First library", spec: specA });
		const second = createMemoryDashboardLibrary([], fixtures());
		const created = await second.create({
			name: "Second library",
			spec: specA,
		});

		const seen: string[][] = [];
		const { result, rerender } = renderHook(
			({ library }: { library: DashboardLibrary }) => {
				const state = useDashboardLibrary("dashboard:hook-test", library);
				seen.push(state.records.map((record) => record.name));
				return state;
			},
			{ initialProps: { library: first } },
		);
		await waitFor(() => expect(result.current.records).toHaveLength(1));

		seen.length = 0;
		rerender({ library: second });
		expect(result.current.isLoading).toBe(true);
		expect(result.current.records).toEqual([]);

		await waitFor(() =>
			expect(result.current.records.map((r) => r.id)).toEqual([created.id]),
		);
		expect(result.current.isLoading).toBe(false);
		expect(seen.flat()).not.toContain("First library");
	});
});
