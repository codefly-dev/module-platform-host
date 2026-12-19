"use client";

import {
	type ReactNode,
	useCallback,
	useEffect,
	useRef,
	useState,
} from "react";
import { Button } from "./button.js";
import { TableBody, TableCell, TableRow } from "./table.js";

export function nearScrollEnd(el: HTMLElement) {
	return (
		el.scrollTop > 0 && el.scrollHeight - el.scrollTop - el.clientHeight <= 120
	);
}

/** One request at a time across the footer and any nested scrolling views.
 * The query owner supplies loading and error state and cancels obsolete reads. */
export function useInfiniteScroll({
	hasMore,
	loading,
	error,
	automatic = true,
	onLoadMore,
	label = "Load more",
	retryLabel = "Retry",
}: {
	hasMore: boolean;
	loading: boolean;
	error?: ReactNode;
	automatic?: boolean;
	onLoadMore: () => Promise<void>;
	label?: string;
	retryLabel?: string;
}) {
	const [el, sentinel] = useState<HTMLDivElement | null>(null);
	const pending = useRef(false);
	const load = useCallback(async () => {
		if (!hasMore || loading || pending.current) return;
		pending.current = true;
		try {
			await onLoadMore();
		} finally {
			pending.current = false;
		}
	}, [hasMore, loading, onLoadMore]);
	const enabled = automatic && hasMore && !error && !loading;
	useEffect(() => {
		if (!enabled || !el || typeof IntersectionObserver === "undefined") return;
		let active = true;
		const observer = new IntersectionObserver(
			(entries) => {
				if (active && entries.some((entry) => entry.isIntersecting))
					void load();
			},
			{ rootMargin: "400px" },
		);
		observer.observe(el);
		return () => {
			active = false;
			observer.disconnect();
		};
	}, [el, enabled, load]);
	return {
		onReachEnd: enabled ? load : undefined,
		footer: hasMore ? (
			<div ref={sentinel} aria-busy={loading}>
				{error && <div role="alert">{error}</div>}
				<Button size="sm" variant="outline" disabled={loading} onClick={load}>
					{error ? retryLabel : label}
				</Button>
			</div>
		) : null,
	};
}

const size = 60;
interface BodyProps<T> {
	rows: readonly T[];
	columnCount: number;
	render: (row: T) => ReactNode;
}

function Block<T>({ rows, render, columnCount }: BodyProps<T>) {
	const ref = useRef<HTMLTableSectionElement>(null);
	const [height, collapse] = useState(0);
	useEffect(() => {
		const el = ref.current;
		if (
			rows.length < size ||
			!el ||
			typeof IntersectionObserver === "undefined"
		)
			return;
		let active = true;
		const observer = new IntersectionObserver(
			(entries) => {
				const entry = entries.at(-1);
				if (!active || !entry) return;
				if (entry.isIntersecting) collapse(0);
				else if (
					!el.contains(document.activeElement) &&
					!document.querySelector('[role="dialog"]')
				)
					collapse(entry.boundingClientRect.height);
			},
			{ rootMargin: "1200px" },
		);
		observer.observe(el);
		return () => {
			active = false;
			observer.disconnect();
		};
	}, [rows.length]);
	return (
		<TableBody ref={ref}>
			{height && rows.length >= size ? (
				<TableRow aria-hidden>
					<TableCell colSpan={columnCount} style={{ height, padding: 0 }} />
				</TableRow>
			) : (
				rows.map(render)
			)}
		</TableBody>
	);
}

/** Window variable-height rows by measured sections. Keep the growing tail
 * mounted so appending a page cannot remount an active row. */
export function VirtualTableBody<T>({
	rows,
	render,
	columnCount,
	enabled = true,
}: BodyProps<T> & { enabled?: boolean }) {
	if (!enabled) return <TableBody>{rows.map(render)}</TableBody>;
	return Array.from({ length: Math.ceil(rows.length / size) }, (_, index) => (
		<Block
			key={index}
			rows={rows.slice(index * size, (index + 1) * size)}
			columnCount={columnCount}
			render={render}
		/>
	));
}
