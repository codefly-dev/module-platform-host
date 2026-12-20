import type {
	AvailableSolution,
	ReviewedSolutionInstall,
	SourceLines,
} from "@/gen/saas/accounts/v1/installations_pb";
import type { CatalogueEntry } from "@/gen/saas/accounts/v1/platform_admin_pb";

export type Lines = Pick<SourceLines, "handwritten" | "generated" | "tests">;
export type ComponentSource = {
	id: string;
	label: string;
	release?: string;
	lines?: Lines;
	parents: string[];
	optional?: boolean;
	installed?: boolean;
};

export function reviewSources(
	review: ReviewedSolutionInstall,
): ComponentSource[] {
	const id = review.principal || review.target;
	return [
		{
			id,
			label: review.target,
			release: review.release,
			lines: review.sourceLines,
			parents: [],
		},
		...review.modules.map((m) => ({
			id: m.principal,
			label: m.target || m.principal,
			release: m.release,
			lines: m.sourceLines,
			parents: m.reachedFrom ?? [],
			optional: !m.required,
			installed: !!m.reuseInstallationId,
		})),
	];
}

// Follow declared edges across catalogue groups. Keep unresolved destinations
// visible and never guess which of two conflicting declarations owns a name.
export function catalogueSources(
	root: CatalogueEntry,
	entries: CatalogueEntry[],
) {
	const project = (e: CatalogueEntry) => ({
		principal: e.principal,
		name: e.name,
		dependencies: e.dependencies,
		sourceRelease: e.sourceRelease,
		lines:
			e.buildSizeValue.case === "buildSize"
				? e.buildSizeValue.value
				: undefined,
	});
	return declaredGraph(project(root), entries.map(project));
}

export function offeredSources(
	root: AvailableSolution,
	entries: AvailableSolution[],
) {
	const project = (e: AvailableSolution) => ({
		principal: e.principal,
		name: e.routeAlias || e.releaseName || e.principal,
		dependencies: e.dependencies,
		sourceRelease: e.releaseVersion,
		lines: e.sourceLines,
		installed: e.installed,
	});
	return declaredGraph(project(root), entries.map(project));
}

type Declaration = {
	principal: string;
	name: string;
	dependencies: string[];
	sourceRelease: string;
	lines?: Lines;
	installed?: boolean;
};

function declaredGraph(root: Declaration, entries: Declaration[]) {
	const byID = new Map<string, Declaration | undefined>();
	for (const e of entries) {
		if (e.principal)
			byID.set(e.principal, byID.has(e.principal) ? undefined : e);
	}
	const nodes = new Map<string, ComponentSource>();
	const pending = [root.principal];
	const incoming = new Map<string, Set<string>>();
	const usedBy = new Set<string>();
	for (const e of entries)
		if (root.principal && e.dependencies?.includes(root.principal))
			usedBy.add(e.name);
	for (let i = 0; i < pending.length; i++) {
		const id = pending[i];
		if (!id || nodes.has(id)) continue;
		const row = id === root.principal ? root : byID.get(id);
		nodes.set(id, {
			id,
			label: row?.name ?? id,
			release: row?.sourceRelease,
			lines: row?.lines,
			installed: row?.installed,
			parents: [],
		});
		for (const dep of row?.dependencies ?? []) {
			if (!dep || dep === id) continue;
			if (!incoming.has(dep)) incoming.set(dep, new Set());
			incoming.get(dep)?.add(id);
			pending.push(dep);
		}
	}
	for (const node of nodes.values())
		node.parents = [...(incoming.get(node.id) ?? [])];
	return { sources: [...nodes.values()], usedBy: [...usedBy].sort() };
}

export function dependencyGraph(sources: ComponentSource[]) {
	const [root, ...rest] = sources;
	const unique = new Map<string, ComponentSource>();
	for (const s of sources) if (!unique.has(s.id)) unique.set(s.id, s);
	const children = new Map<string, string[]>();
	for (const s of unique.values())
		for (const parent of new Set(s.parents)) {
			if (parent === s.id || !unique.has(parent)) continue;
			const row = children.get(parent) ?? [];
			row.push(s.id);
			children.set(parent, row);
		}
	// Shortest distance keeps a shared component on one row, including cycles.
	const depth = new Map<string, number>([[root.id, 0]]);
	const queue = [root.id];
	for (let i = 0; i < queue.length; i++) {
		const from = queue[i];
		for (const to of children.get(from) ?? []) {
			if (depth.has(to)) continue;
			depth.set(to, (depth.get(from) ?? 0) + 1);
			queue.push(to);
		}
	}
	// Where several paths reach one component, place it beyond its callers.
	// Leave cycles at their finite discovery depth.
	const incoming = new Map<string, number>();
	for (const targets of children.values())
		for (const id of targets)
			if (id !== root.id) incoming.set(id, (incoming.get(id) ?? 0) + 1);
	const ordered = [root.id];
	const longest = new Map([[root.id, 0]]);
	for (let i = 0; i < ordered.length; i++) {
		const parent = ordered[i];
		for (const child of children.get(parent) ?? []) {
			if (child === root.id) continue;
			longest.set(
				child,
				Math.max(longest.get(child) ?? 0, (depth.get(parent) ?? 0) + 1),
			);
			const remain = (incoming.get(child) ?? 1) - 1;
			incoming.set(child, remain);
			if (remain === 0) {
				depth.set(child, longest.get(child) ?? 1);
				ordered.push(child);
			}
		}
	}
	const layers: ComponentSource[][] = [[root]];
	for (const s of unique.values()) {
		if (s.id === root.id) continue;
		const level = depth.get(s.id) ?? 1;
		layers[level] ??= [];
		layers[level].push(s);
	}
	const modules = [...unique.values()].slice(1).filter((s) => !s.optional);
	const counted = modules.filter((s) => s.lines !== undefined);
	const measured = [...unique.values()].filter((s) => !s.optional && s.lines);
	function sum(nodes: ComponentSource[], field: keyof Lines) {
		return nodes.reduce(
			(total, node) => total + (node.lines?.[field] ?? BigInt(0)),
			BigInt(0),
		);
	}
	return {
		root,
		modules,
		layers,
		children,
		unique,
		measured: measured.length,
		missing: modules.length + 1 - measured.length,
		hasEdges: children.size > 0,
		moduleLines: counted.length ? sum(counted, "handwritten") : undefined,
		tests: measured.length ? sum(measured, "tests") : undefined,
		generated: measured.length ? sum(measured, "generated") : undefined,
		optional: rest.filter((s) => s.optional).length,
	};
}
