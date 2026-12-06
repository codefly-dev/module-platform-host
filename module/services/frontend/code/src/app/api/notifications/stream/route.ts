import { ConnectError, createClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { NotificationService } from "@/gen/saas/accounts/v1/notifications_pb";
import { requireAccountsConnect } from "../../../../../server/accounts-bindings.mjs";

export async function GET(req: Request) {
	let connectURL: string;
	try {
		connectURL = requireAccountsConnect();
	} catch {
		return Response.json(
			{ error: "notification backend unavailable" },
			{ status: 503 },
		);
	}
	// Never accept credentials in URLs; query strings leak through logs, traces,
	// history, and referrer metadata.
	const authHeader = req.headers.get("Authorization");
	const notifications = createClient(
		NotificationService,
		createConnectTransport({ baseUrl: connectURL, useBinaryFormat: false }),
	);
	const encoder = new TextEncoder();

	const stream = new ReadableStream({
		start(controller) {
			const push = (data: unknown) => {
				controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`));
			};

			const poll = async () => {
				try {
					const { count } = await notifications.getUnreadCount(
						{},
						{
							headers: authHeader ? { Authorization: authHeader } : {},
							signal: req.signal,
						},
					);
					push({ unreadCount: count });
				} catch (error) {
					if (
						!req.signal.aborted &&
						error instanceof ConnectError &&
						!error.cause
					) {
						push({ unreadCount: 0 });
					}
				}
			};

			// Fire immediately, then every 5 seconds.
			void poll();
			const interval = setInterval(poll, 5_000);

			req.signal.addEventListener("abort", () => {
				clearInterval(interval);
				controller.close();
			});
		},
	});

	return new Response(stream, {
		headers: {
			"Content-Type": "text/event-stream",
			"Cache-Control": "no-cache",
			Connection: "keep-alive",
		},
	});
}
