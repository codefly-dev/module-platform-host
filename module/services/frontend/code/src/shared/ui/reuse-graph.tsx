"use client";

import { GitFork, Network } from "lucide-react";
import { useId, useState } from "react";
import {
	type ComponentSource,
	dependencyGraph,
} from "@/shared/lib/reuse-graph";

const number = new Intl.NumberFormat("en-US");
const count = (v?: bigint) => (v === undefined ? "—" : number.format(v));
const width = 152,
	height = 60,
	step = 190,
	row = 80;

export function ReuseGraph({
	sources,
	kind,
	usedBy,
	declared = false,
}: {
	sources: ComponentSource[];
	kind: string;
	usedBy?: string[];
	declared?: boolean;
}) {
	const [focus, select] = useState("");
	const marker = useId().replaceAll(":", "");
	if (!sources.length)
		return (
			<p className="text-sm text-muted-foreground">
				No applied dependency information for this release.
			</p>
		);
	const graph = dependencyGraph(sources);
	const selected = graph.unique.get(focus) ?? graph.root;
	const rows = Math.max(...graph.layers.map((group) => group.length));
	const W = (graph.layers.length - 1) * step + width + 36,
		H = rows * row + 8;
	const positions = new Map<string, { x: number; y: number }>();
	graph.layers.forEach((layer, i) => {
		layer.forEach((node, j) => {
			positions.set(node.id, {
				x: 12 + step * i,
				y: 14 + ((rows - layer.length) / 2 + j) * row,
			});
		});
	});
	const names = (ids: string[]) =>
		ids.map((id) => graph.unique.get(id)?.label ?? id).join(", ");
	const direct = graph.children.get(selected.id) ?? [];
	const parents = selected === graph.root && usedBy ? [] : selected.parents;
	const total = graph.modules.length + 1;
	const own = graph.root.lines?.handwritten;
	const share =
		graph.missing === 0 &&
		own !== undefined &&
		graph.moduleLines !== undefined &&
		own + graph.moduleLines > BigInt(0)
			? Number((graph.moduleLines * BigInt(1000)) / (graph.moduleLines + own)) /
				10
			: undefined;
	return (
		<section
			aria-label="Dependency graph"
			className="min-w-0 rounded-xl border bg-background text-sm shadow-sm"
		>
			<div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-4">
				<h3 className="flex items-center gap-2 font-semibold">
					<Network aria-hidden="true" size={16} /> Dependency graph
				</h3>
				<span className="text-xs text-muted-foreground">
					{graph.modules.length} {declared ? "declared" : "required"}{" "}
					{graph.modules.length === 1 ? "dependency" : "dependencies"}
					{graph.optional > 0 ? ` · ${graph.optional} optional` : ""}
				</span>
			</div>
			<div className="grid grid-cols-3 gap-2 p-4 tabular-nums">
				{[
					[kind === "module" ? "This module" : "Solution", count(own)],
					["Dependencies", count(graph.moduleLines)],
					["Tests", count(graph.tests)],
				].map(([label, value]) => (
					<div key={label} className="min-w-0">
						<div className="text-xs text-muted-foreground">{label}</div>
						<div className="text-lg font-semibold tracking-tight break-words">
							{value}
						</div>
					</div>
				))}
			</div>
			{share !== undefined && (
				<div className="px-4 pb-3">
					<div
						aria-hidden="true"
						className="flex h-2 overflow-hidden rounded-full bg-indigo-500"
					>
						<div
							className="ml-auto h-full bg-teal-500"
							style={{ width: `${share}%` }}
						/>
					</div>
					<div className="mt-1.5 text-xs">
						<strong>{share}%</strong> of handwritten lines come from
						dependencies.
					</div>
				</div>
			)}
			<div className="border-y bg-muted/30">
				<fieldset
					className="min-w-0 max-h-[348px] overflow-auto"
					aria-label="Select a component to inspect its connections"
				>
					<div className="relative mx-auto" style={{ width: W, height: H }}>
						<svg
							aria-hidden="true"
							className="absolute inset-0 text-muted-foreground"
							width={W}
							height={H}
						>
							<defs>
								<marker
									id={marker}
									markerWidth="6"
									markerHeight="6"
									refX="5"
									refY="3"
									orient="auto"
								>
									<path d="M0,0 L6,3 L0,6 Z" fill="context-stroke" />
								</marker>
							</defs>
							{Array.from(graph.children, ([from, targets]) =>
								targets.map((to) => {
									const a = positions.get(from),
										b = positions.get(to);
									if (!a || !b) return null;
									const active = from === selected.id || to === selected.id;
									const x = a.x + width,
										y = a.y + height / 2;
									const tx = b.x - 3,
										ty = b.y + height / 2;
									// Bypass intervening cards through the gutter above the drawing.
									const path =
										b.x - a.x === step
											? `M${x},${y} C${x + 22},${y} ${tx - 22},${ty} ${tx},${ty}`
											: a.x === b.x
												? `M${x},${y} C${x + 24},${y} ${x + 24},${ty} ${x + 3},${ty}`
												: `M${x},${y} H${x + 12} V5 H${tx - 9} V${ty} H${tx}`;
									return (
										<path
											key={JSON.stringify([from, to])}
											d={path}
											stroke="currentColor"
											fill="none"
											markerEnd={`url(#${marker})`}
											className={
												active
													? "text-teal-600 dark:text-teal-400"
													: "opacity-40"
											}
											strokeWidth={active ? 1.8 : 1.2}
											strokeDasharray={
												graph.unique.get(to)?.optional ? "4 3" : undefined
											}
										/>
									);
								}),
							)}
						</svg>
						{Array.from(graph.unique.values(), (node) => {
							const current = node.id === selected.id;
							const root = node.id === graph.root.id;
							const pos = positions.get(node.id);
							return (
								<button
									type="button"
									key={node.id}
									aria-pressed={current}
									title={node.label}
									onClick={() => select(node.id)}
									style={{ left: pos?.x, top: pos?.y, width, height }}
									className={
										"absolute rounded-lg border bg-background px-3 text-left shadow-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 " +
										(current
											? "border-primary ring-1 ring-primary"
											: "hover:border-foreground/60")
									}
								>
									<span className="flex items-center gap-1.5">
										<span
											aria-hidden="true"
											className={
												"size-2 shrink-0 rounded-full " +
												(root ? "bg-indigo-500" : "bg-teal-500")
											}
										/>
										<span className="truncate text-xs font-semibold">
											{node.label}
										</span>
										{node.parents.length > 1 && (
											<GitFork
												size={13}
												aria-label="Shared dependency"
												className="ml-auto shrink-0"
											/>
										)}
									</span>
									<span className="block truncate text-xs text-muted-foreground">
										{node.optional
											? "Optional"
											: node.lines
												? `${count(node.lines.handwritten)} lines`
												: "Unmeasured"}
										{node.installed ? " · Installed" : ""}
									</span>
								</button>
							);
						})}
					</div>
				</fieldset>
				{!graph.hasEdges && sources.length > 1 && (
					<p className="px-4 pb-2 text-xs">
						This review lists dependencies without their connections.
					</p>
				)}
			</div>
			<div
				aria-live="polite"
				className="space-y-1 px-4 py-3 text-xs [overflow-wrap:anywhere]"
			>
				<div className="font-semibold">
					{selected.label}{" "}
					<span className="font-normal text-muted-foreground">
						{selected.release}
					</span>
				</div>
				<p>
					{selected.lines
						? count(selected.lines.handwritten) +
							" handwritten · " +
							count(selected.lines.tests) +
							" test · " +
							count(selected.lines.generated) +
							" generated lines"
						: "Source lines unavailable for this component."}
				</p>
				{parents.length > 0 && <p>Used by {names(parents)}</p>}
				{selected === graph.root && !!usedBy?.length && (
					<p>Used by {usedBy.join(", ")}</p>
				)}
				{direct.length > 0 && <p>Depends on {names(direct)}</p>}
				{selected.installed && <p>Already installed in this organization.</p>}
			</div>
			<p className="border-t px-4 py-2.5 text-xs leading-relaxed text-muted-foreground">
				{graph.missing > 0 && (
					<strong>
						Partial data · {graph.measured} of {total} measured.{" "}
					</strong>
				)}
				Handwritten source lines, counting each component once. Tests are
				separate.{" "}
				{graph.generated !== undefined && (
					<>{count(graph.generated)} generated lines excluded. </>
				)}
				{graph.optional > 0 ? "Optional modules excluded. " : ""}
				{declared ? "Declared dependencies may be optional. " : ""}Counts cover
				whole components, including code this release may never call.
			</p>
		</section>
	);
}
