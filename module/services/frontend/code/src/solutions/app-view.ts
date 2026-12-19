export type AppCallbacks = ReadonlyMap<string, () => void>;

type AppAction = Readonly<{ label: string; operation: string }>;

function hasOnly<K extends string>(
	value: unknown,
	first: K,
	second: K,
): value is Record<K, unknown> {
	return (
		typeof value === "object" &&
		value !== null &&
		!Array.isArray(value) &&
		Object.keys(value).length === 2 &&
		Object.hasOwn(value, first) &&
		Object.hasOwn(value, second)
	);
}

function isText(value: unknown): value is string {
	// Match the authoring reader, including U+0085 and the byte order mark.
	return typeof value === "string" && /[^\p{White_Space}\uFEFF]/u.test(value);
}

function isOperation(value: unknown): value is string {
	if (typeof value !== "string") return false;
	const parts = value.split(".");
	return (
		parts.length >= 2 &&
		parts.every(
			(part) =>
				part.length <= 63 && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(part),
		)
	);
}

/**
 * Bind parsed ui/view.json to one trusted parent's callbacks. Refuse the
 * whole view on any mismatch. Only the returned action objects can dispatch.
 * Call dispose() when finished using a standalone binding. Dispatch reports
 * whether the callback was invoked and leaves its outcome to the parent.
 */
export function bindAppView(input: unknown, callbacks: AppCallbacks) {
	if (
		!hasOnly(input, "title", "actions") ||
		!isText(input.title) ||
		!Array.isArray(input.actions)
	)
		return null;

	const handlers = new Map<AppAction, () => void>();
	const seen = new Set<string>();
	for (const action of input.actions) {
		if (!hasOnly(action, "label", "operation")) return null;
		const { label, operation } = action;
		if (!isText(label) || !isOperation(operation) || seen.has(operation))
			return null;
		const callback = callbacks.get(operation);
		if (typeof callback !== "function") return null;
		seen.add(operation);
		handlers.set(Object.freeze({ label, operation }), callback);
	}

	return {
		title: input.title,
		actions: Object.freeze([...handlers.keys()]),
		dispatch(action: AppAction): boolean {
			const callback = handlers.get(action);
			if (!callback || callbacks.get(action.operation) !== callback)
				return false;
			callback();
			return true;
		},
		dispose() {
			handlers.clear();
		},
	};
}
