import { resolveCodeflyGatewayContext } from "@/lib/codefly-gateway-context";
import { gatewayBase } from "@/lib/gateway-endpoint";
import { INTERNAL_TOKEN_HEADER } from "@/lib/internal-token";
import {
	type AppRequest,
	appAccess,
	appRequest,
} from "@/solutions/solution-apps";

const headers = {
	"cache-control": "no-store",
	"x-content-type-options": "nosniff",
};
const errors = new Map([
	[400, "Invalid app request."],
	[401, "Sign in again."],
	[403, "App access denied."],
	[404, "No app declaration."],
	[409, "App access has changed."],
	[503, "Apps unavailable."],
]);

function failure(status: number) {
	return Response.json(
		{ error: errors.get(status) ?? errors.get(503) },
		{ headers, status: errors.has(status) ? status : 503 },
	);
}

function json(message: Request | Response) {
	return /^application\/json(?:\s*;\s*charset=(?:utf-8|"utf-8"))?$/i.test(
		message.headers.get("content-type") ?? "",
	);
}

async function readRequest(request: Request) {
	if (
		!json(request) ||
		request.headers.has("content-encoding") ||
		request.url.includes("?") ||
		!request.body
	)
		return;
	// The browser sends only a flat selection, never arbitrary module input.
	const reader = request.body.getReader();
	const decoder = new TextDecoder("utf-8", { fatal: true });
	let size = 0;
	let raw = "";
	for (;;) {
		const { value, done } = await reader.read();
		if (done) break;
		size += value.length;
		if (size > 16384) {
			await reader.cancel();
			return;
		}
		raw += decoder.decode(value, { stream: true });
	}
	raw += decoder.decode();
	const parsed = appRequest.parse(JSON.parse(raw));
	// In a flat object each key contributes exactly one colon outside strings.
	// JSON.parse alone would silently discard repeated (even escaped) keys.
	const outside = raw.replace(/"(?:[^"\\]|\\.)*"/g, "");
	const fields = outside.split(":").length - 1;
	// A fraction or exponent must not round to a different, valid revision.
	if (/[.eE-]/.test(outside)) return;
	if (fields === Object.keys(parsed).length) return parsed;
}

function validAccess(body: unknown, request: AppRequest) {
	const access = appAccess.parse(body);
	if (access.installationId !== request.installationId) return false;
	if (access.protected) {
		if (!access.digest.trim() || !access.revision) return false;
	} else if (
		request.kind !== "inspect" ||
		!access.availableDigest ||
		access.grants.length
	)
		return false;
	if (
		access.availableDigest &&
		(request.kind !== "inspect" ||
			!access.manager ||
			access.availableDigest === access.digest ||
			access.grants.length ||
			!access.apps.length)
	)
		return false;
	const names = new Set<string>();
	for (const app of access.apps) {
		if (
			names.has(app.name) ||
			(access.availableDigest && (app.user || app.admin))
		)
			return false;
		names.add(app.name);
		const opened = request.kind === "open" && request.app === app.name;
		if (opened && (!app.user || app.suspended)) return false;
		if (!opened && app.actions.some((action) => action.ticket)) return false;
	}
	return request.kind !== "open" || names.has(request.app);
}

// Never relay diagnostic, routing or credential material, including inside
// an otherwise valid module result. Reject the entire answer on a mismatch.
function safeAnswer(value: unknown, secrets: string[]): boolean {
	if (typeof value === "string")
		return (
			!/(?::\/\/|\bbearer\s)/i.test(value) &&
			!secrets.some((secret) => value.includes(secret))
		);
	if (value === null || typeof value !== "object") return true;
	return Object.entries(value).every(
		([key, item]) =>
			!/^(?:calls?|urls?|uri|authorization|headers?|cookies?|credentials?|password|secret|(?:access|refresh|internal)?token|workcontext|appaccess|procedure)$/i.test(
				key.replace(/[-_]/g, ""),
			) &&
			safeAnswer(key, secrets) &&
			safeAnswer(item, secrets),
	);
}

export async function POST(request: Request): Promise<Response> {
	try {
		const context = resolveCodeflyGatewayContext();
		if (!context) return failure(503);
		const site = request.headers.get("sec-fetch-site");
		if (
			request.headers.get("origin") !== context.publicOrigin ||
			(site !== null && site !== "same-origin")
		)
			return failure(403);
		const authorization = request.headers.get("authorization");
		if (
			!authorization ||
			!/^Bearer (?!cfly_sk_)[A-Za-z0-9._~+/-]+=*$/.test(authorization)
		)
			return failure(401);
		const selection = await readRequest(request).catch(() => undefined);
		if (!selection) return failure(400);
		const base = gatewayBase();
		if (!base) return failure(503);
		const upstream = await fetch(`${base}/_solution-apps`, {
			method: "POST",
			headers: {
				[INTERNAL_TOKEN_HEADER]: context.internalToken,
				"X-Codefly-Public-Origin": context.publicOrigin,
				authorization,
				"content-type": "application/json",
			},
			body: JSON.stringify(selection),
			cache: "no-store",
			redirect: "error",
			signal: request.signal,
		});
		// A generic route miss on an older gateway is not evidence that the
		// installation is ordinary. Preserve the explicit marker to the browser.
		if (upstream.status !== 404 && upstream.status !== 200)
			return failure(upstream.status);
		if (!json(upstream)) return failure(503);
		const body = await upstream.json();
		if (upstream.status === 404) {
			if (
				selection.kind !== "inspect" ||
				upstream.headers.get("x-codefly-app-access") !== "ordinary/v1" ||
				typeof body?.error !== "string"
			)
				return failure(503);
			const ordinary = failure(404);
			ordinary.headers.set("X-Codefly-App-Access", "ordinary/v1");
			return ordinary;
		}
		if (
			!body ||
			typeof body !== "object" ||
			Array.isArray(body) ||
			(selection.kind !== "run" && !validAccess(body, selection)) ||
			!safeAnswer(body, [context.internalToken, authorization.slice(7)])
		)
			return failure(503);
		return Response.json(body, { headers });
	} catch {
		return failure(503);
	}
}
