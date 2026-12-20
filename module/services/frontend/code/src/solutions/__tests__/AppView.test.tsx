import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { AppView } from "../AppView";

afterEach(cleanup);

const action = { label: "Read", operation: "item.read" };
const input = { title: "Example", actions: [action] };

it("renders only text and non-submitting buttons, with no event arguments", () => {
	const title = "<img src='/other'>";
	const label = "<a href='/other'>Read</a>";
	const callback = vi.fn();
	const submit = vi.fn();
	const { container } = render(
		<StrictMode>
			<form onSubmit={submit}>
				<AppView
					input={{ title, actions: [{ ...action, label }] }}
					callbacks={new Map([[action.operation, callback]])}
				/>
			</form>
		</StrictMode>,
	);
	expect(screen.getByRole("heading", { name: title })).toBeTruthy();
	expect(container.querySelector("img,a,iframe,script")).toBeNull();
	const button = screen.getByRole("button", { name: label });
	expect(button.getAttribute("type")).toBe("button");
	fireEvent.click(button);
	expect(callback.mock.calls).toEqual([[]]);
	expect(submit).not.toHaveBeenCalled();
});

it("keeps simultaneous mounts separate and removes all actions on refusal", () => {
	const first = vi.fn();
	const second = vi.fn();
	const a = render(
		<AppView input={input} callbacks={new Map([[action.operation, first]])} />,
	);
	const b = render(
		<AppView input={input} callbacks={new Map([[action.operation, second]])} />,
	);
	const [left, right] = screen.getAllByRole("button");
	fireEvent.click(right);
	expect(first).not.toHaveBeenCalled();
	expect(second).toHaveBeenCalledTimes(1);
	a.rerender(<AppView input={input} callbacks={new Map()} />);
	expect(screen.getByRole("alert")).toBeTruthy();
	expect(screen.getByRole("button")).toBe(right);
	b.unmount();
	fireEvent.click(left);
	fireEvent.click(right);
	expect(first).not.toHaveBeenCalled();
	expect(second).toHaveBeenCalledTimes(1);
});
