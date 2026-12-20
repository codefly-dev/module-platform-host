import { expect, it, vi } from "vitest";
import { bindAppView } from "../app-view";

const read = { label: "Read", operation: "item.read" };
const update = { label: "Update", operation: "item.update" };
const input = { title: "Example", actions: [read] };

it("keeps view order and binds by operation independently of labels and map order", () => {
	const onRead = vi.fn();
	const onUpdate = vi.fn();
	const callbacks = new Map([
		[read.operation, onRead],
		[update.operation, onUpdate],
	]);
	const actions = [{ ...update, label: read.label }, read];
	const view = bindAppView({ ...input, actions }, callbacks);
	if (!view) throw new Error("Expected the view to bind");
	expect(view.actions).toEqual(actions);
	actions[0].operation = read.operation;
	expect(view.dispatch(view.actions[0])).toBe(true);
	expect(onUpdate.mock.calls).toEqual([[]]);
	expect(onRead).not.toHaveBeenCalled();
});

it("binds a subset without calling anything and dispatches only its own actions", () => {
	const first = vi.fn();
	const second = vi.fn();
	const unused = vi.fn();
	const a = bindAppView(input, new Map([[read.operation, first]]));
	const b = bindAppView(
		input,
		new Map([
			[read.operation, second],
			[update.operation, unused],
		]),
	);
	if (!a || !b) throw new Error("Expected both views to bind");
	expect(a.title).toBe(input.title);
	expect(a.actions).toEqual(input.actions);
	expect(b.dispatch(update)).toBe(false);
	expect(b.dispatch(a.actions[0])).toBe(false);
	expect(a.dispatch({ ...a.actions[0] })).toBe(false);
	expect(first).not.toHaveBeenCalled();
	expect(second).not.toHaveBeenCalled();
	expect(a.dispatch(a.actions[0])).toBe(true);
	expect(first.mock.calls).toEqual([[]]);
	a.dispose();
	expect(a.dispatch(a.actions[0])).toBe(false);
	expect(first).toHaveBeenCalledTimes(1);
	expect(b.dispatch(b.actions[0])).toBe(true);
	expect(second.mock.calls).toEqual([[]]);
	expect(unused).not.toHaveBeenCalled();
});

it("refuses stale requests after a callback is removed or replaced", () => {
	const original = vi.fn();
	const replacement = vi.fn();
	const callbacks = new Map([[read.operation, original]]);
	const view = bindAppView(input, callbacks);
	if (!view) throw new Error("Expected the view to bind");
	callbacks.delete(read.operation);
	expect(view.dispatch(view.actions[0])).toBe(false);
	callbacks.set(read.operation, replacement);
	expect(view.dispatch(view.actions[0])).toBe(false);
	expect(original).not.toHaveBeenCalled();
	expect(replacement).not.toHaveBeenCalled();
});

it("refuses the whole view on missing or unapproved operations and extra fields", () => {
	const callback = vi.fn();
	const callbacks = new Map([[read.operation, callback]]);
	for (const invalid of [
		null,
		{ actions: [read] },
		{ title: " ", actions: [read] },
		{ title: "\ufeff", actions: [read] },
		{ ...input, actions: [{ ...read, label: "\u0085" }] },
		{ ...input, actions: [{ ...read, label: " \ufeff\u0085 " }] },
		{ title: "Example" },
		{ ...input, actions: {} },
		{ ...input, app: "editor" },
		{ ...input, actions: [read, update] },
		{ ...input, actions: [read, { ...read, label: "Again" }] },
		{ ...input, actions: [null] },
		{ ...input, actions: [{ label: "Missing" }] },
		{ ...input, actions: [{ ...read, label: {} }] },
		{ ...input, actions: [{ ...read, label: " " }] },
		{ ...input, actions: [{ ...read, url: "/other" }] },
		{ ...input, actions: [{ ...read, headers: {} }] },
		{ ...input, actions: [{ ...read, installation: "other" }] },
	]) {
		expect(bindAppView(invalid, callbacks)).toBeNull();
	}
	expect(bindAppView(input, new Map([["item.*", callback]]))).toBeNull();
	expect(callback).not.toHaveBeenCalled();
});

it("requires exact dotted operation IDs even if the parent supplies a bad key", () => {
	for (const operation of [
		"",
		"*",
		"item.*",
		"read",
		".read",
		"item..read",
		"item.Read",
		"item.read-",
		"item/read",
		"item.read ",
		`item.${"a".repeat(64)}`,
	]) {
		const view = { ...input, actions: [{ ...read, operation }] };
		expect(bindAppView(view, new Map([[operation, vi.fn()]]))).toBeNull();
	}
	const operation = `item-list.v2.${"a".repeat(63)}`;
	const view = { ...input, actions: [{ ...read, operation }] };
	expect(bindAppView(view, new Map([[operation, vi.fn()]]))).not.toBeNull();
});
