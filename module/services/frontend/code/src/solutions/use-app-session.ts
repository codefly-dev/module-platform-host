import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { teamQueries } from "@/features/teams/service/queries";
import { useAuth } from "@/lib/auth";
import { authedFetch, getToken } from "@/lib/connect/token-store";
import type { AppAccess, AppRequest } from "./solution-apps";

type State =
	| { kind: "pending" }
	| { kind: "ordinary" }
	| { kind: "error"; status: number }
	| {
			kind: "ready";
			access: AppAccess;
			opened?: string;
			result?: string;
			saved?: boolean;
	  };

async function post(request: AppRequest, signal: AbortSignal) {
	const path = "/api/solution-apps";
	const init: RequestInit = {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(request),
		cache: "no-store",
		credentials: "omit",
		redirect: "error",
		signal,
	};
	if (request.kind === "inspect") return authedFetch(path, init);
	// Never replay a change or single-use action under a refreshed session.
	const token = getToken();
	if (!token) return new Response(null, { status: 401 });
	return fetch(path, {
		...init,
		headers: { ...init.headers, authorization: `Bearer ${token}` },
	});
}

async function answer(
	request: AppRequest,
	signal: AbortSignal,
	previous?: AppAccess,
): Promise<State> {
	try {
		const response = await post(request, signal);
		if (
			response.status === 404 &&
			request.kind === "inspect" &&
			response.headers.get("X-Codefly-App-Access") === "ordinary/v1" &&
			typeof (await response.json()).error === "string"
		)
			return { kind: "ordinary" };
		if (!response.ok) return { kind: "error", status: response.status };
		if (request.kind === "run") {
			if (!previous) return { kind: "error", status: 409 };
			// Discard the whole batch of tickets after one selection.
			const result = JSON.stringify(await response.json(), null, 2);
			const apps = previous.apps.map((app) => ({
				...app,
				actions: app.actions.map(({ label, operation }) => ({
					label,
					operation,
				})),
			}));
			return { kind: "ready", access: { ...previous, apps }, result };
		}
		const access: AppAccess = await response.json();
		if (
			access.installationId !== request.installationId ||
			typeof access.protected !== "boolean"
		)
			return { kind: "error", status: 503 };
		return {
			kind: "ready",
			access,
			opened: request.kind === "open" ? request.app : undefined,
			saved: request.kind !== "inspect" && request.kind !== "open",
		};
	} catch {
		return { kind: "error", status: 503 };
	}
}

export function useAppSession(installationId: string) {
	const [state, setState] = useState<State>({ kind: "pending" });
	const queryClient = useQueryClient();
	const { organizationId } = useAuth();
	const flight = useRef<AbortController | null>(null);

	useEffect(() => {
		const controller = new AbortController();
		void answer({ kind: "inspect", installationId }, controller.signal).then(
			(initial) => {
				if (!controller.signal.aborted) setState(initial);
			},
		);
		return () => {
			controller.abort();
			flight.current?.abort();
		};
	}, [installationId]);

	async function send(request: AppRequest) {
		if (flight.current || state.kind === "pending") return;
		const controller = new AbortController();
		flight.current = controller;
		setState({ kind: "pending" });
		const next = await answer(
			request,
			controller.signal,
			state.kind === "ready" ? state.access : undefined,
		);
		if (
			request.kind === "activate" &&
			next.kind === "ready" &&
			organizationId
		) {
			void queryClient.invalidateQueries({
				queryKey: teamQueries.list(organizationId).queryKey,
			});
		}
		if (!controller.signal.aborted) setState(next);
		flight.current = null;
	}

	return { state, send };
}
