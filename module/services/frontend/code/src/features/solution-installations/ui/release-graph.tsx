"use client";

import type { AvailableSolution } from "@/gen/saas/accounts/v1/installations_pb";
import { offeredSources } from "@/shared/lib/reuse-graph";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogHeader,
	DialogTitle,
} from "@/shared/ui";
import { ReuseGraph } from "@/shared/ui/reuse-graph";
import { useAvailableSolutions } from "../service/queries";

export function ReleaseDialog({
	root,
	entries,
	onClose,
}: {
	root: AvailableSolution;
	entries: AvailableSolution[];
	onClose: () => void;
}) {
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			<DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
				<DialogHeader>
					<DialogTitle>{root.routeAlias}</DialogTitle>
					<DialogDescription>
						Offered release · {root.releasePublisher}/{root.releaseName}@
						{root.releaseVersion}
					</DialogDescription>
				</DialogHeader>
				<ReuseGraph
					declared
					kind={root.kind}
					{...offeredSources(root, entries)}
				/>
			</DialogContent>
		</Dialog>
	);
}

// Reuse the organization's catalogue. Module pages cannot request solution consent.
export function ReleaseGraph({
	orgId,
	targetId,
	kind,
}: {
	orgId: string;
	targetId: string;
	kind: string;
}) {
	const available = useAvailableSolutions(orgId);
	const root = available.data?.find((e) => e.targetId === targetId);
	if (available.isError || !root?.principal) return null;
	return (
		<details className="min-w-0 space-y-3">
			<summary className="cursor-pointer text-sm font-medium">
				Dependency graph and source lines
			</summary>
			<p className="text-xs text-muted-foreground">
				The offered release may differ from the installed version.
			</p>
			<ReuseGraph
				declared
				kind={kind}
				{...offeredSources(root, available.data ?? [])}
			/>
		</details>
	);
}
