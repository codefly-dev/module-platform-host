// @vitest-environment happy-dom
import {
	act,
	cleanup,
	fireEvent,
	render,
	screen,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import {
	nearScrollEnd,
	useInfiniteScroll,
	VirtualTableBody,
} from "../infinite-scroll.js";

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});
function observe() {
	let notify: (visible: boolean) => void = () => {};
	vi.stubGlobal(
		"IntersectionObserver",
		class {
			constructor(cb: IntersectionObserverCallback) {
				notify = (visible) =>
					cb(
						[
							{
								isIntersecting: visible,
								boundingClientRect: { height: 560 },
							} as IntersectionObserverEntry,
						],
						this as unknown as IntersectionObserver,
					);
			}
			observe() {}
			disconnect() {}
		},
	);
	return (visible: boolean) =>
		act(() => {
			notify(visible);
		});
}

it("shares one request across triggers, pauses on error and allows a manual retry", async () => {
	const trigger = observe();
	const next = vi.fn(async () => {});
	function List({ error = false }) {
		const { footer, onReachEnd } = useInfiniteScroll({
			onLoadMore: next,
			loading: false,
			hasMore: true,
			error: error ? "Offline" : null,
		});
		return (
			<>
				<button type="button" onClick={onReachEnd}>
					End
				</button>
				{footer}
			</>
		);
	}
	const view = render(<List />);
	trigger(true);
	fireEvent.click(screen.getByText("End"));
	expect(next).toHaveBeenCalledTimes(1);
	await act(async () => {});
	view.rerender(<List error />);
	trigger(true);
	expect(next).toHaveBeenCalledTimes(1);
	fireEvent.click(screen.getByText("Retry"));
	expect(next).toHaveBeenCalledTimes(2);
	expect(
		nearScrollEnd(
			Object.assign(document.createElement("div"), { scrollTop: 0 }),
		),
	).toBe(false);
});

it("preserves focus and measured space when windowing rows", () => {
	const trigger = observe();
	render(
		<table>
			<VirtualTableBody
				columnCount={6}
				rows={Array.from({ length: 60 }, (_, i) => i)}
				render={(i) => (
					<tr key={i}>
						<td>
							<button type="button">{i}</button>
						</td>
					</tr>
				)}
			/>
		</table>,
	);
	const first = screen.getByText("0");
	first.focus();
	trigger(false);
	expect(first.isConnected).toBe(true);
	first.blur();
	trigger(false);
	expect(
		document.querySelector('td[colspan="6"]')?.getAttribute("style"),
	).toContain("560px");
	trigger(true);
	expect(screen.getAllByRole("button")).toHaveLength(60);
});

it("shows filtered rows even when the previous block was offscreen", () => {
	const trigger = observe();
	const table = (rows: number[]) => (
		<table>
			<VirtualTableBody
				columnCount={1}
				rows={rows}
				render={(i) => (
					<tr key={i}>
						<td>{i}</td>
					</tr>
				)}
			/>
		</table>
	);
	const view = render(table(Array.from({ length: 60 }, (_, i) => i)));
	trigger(false);
	expect(screen.queryByText("42")).toBeNull();
	view.rerender(table([42]));
	expect(screen.getByText("42")).toBeTruthy();
});
