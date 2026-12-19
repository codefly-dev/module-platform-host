import { useLayoutEffect, useMemo, useRef } from "react";
import { Button } from "@/shared/ui";
import { type AppCallbacks, bindAppView } from "./app-view";

/**
 * Local pilot only. A trusted client component passes parsed ui/view.json and
 * a callback map scoped to one app in one installation. Replace props rather
 * than mutating them and key the mount by the parent-owned instance.
 *
 * The host draws text and buttons. No app code runs or receives browser
 * credentials. Labels are author text and can misdescribe an operation.
 * The parent owns approvals, any confirmation and callback failures.
 * No route, delivery, transport or runtime authorization is provided here.
 */
export function AppView({
	input,
	callbacks,
}: {
	input: unknown;
	callbacks: AppCallbacks;
}) {
	const view = useMemo(() => bindAppView(input, callbacks), [input, callbacks]);
	const mounted = useRef<typeof view>(null);

	// Route even a retained click handler through the currently committed
	// binding. A replacement binding will refuse the old action by identity.
	useLayoutEffect(() => {
		mounted.current = view;
		return () => {
			mounted.current = null;
		};
	}, [view]);

	if (!view) return <p role="alert">This app view is unavailable.</p>;

	return (
		<section className="flex flex-col gap-3">
			<h2 className="text-lg font-semibold">{view.title}</h2>
			<div className="flex flex-wrap gap-2">
				{view.actions.map((action) => (
					<Button
						key={action.operation}
						type="button"
						onClick={() => mounted.current?.dispatch(action)}
					>
						{action.label}
					</Button>
				))}
			</div>
		</section>
	);
}
