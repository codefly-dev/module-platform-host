// Run from a trusted operator checkout. Only the public frontend handles requests.
// Each row is a known, approved read of a deterministic non-sensitive fixture.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { appAccess, appRequest } from "../src/solutions/solution-apps.ts";

const id = z.string().trim().min(1);
const selection = z.strictObject({
	target: appAccess.shape.target,
	installationId: id,
	digest: id,
	app: appAccess.shape.apps.element.shape.name,
	operation: id,
	expected: z
		.record(z.string(), z.json())
		.refine((v) => Object.keys(v).length > 0),
});
const plan = z.strictObject({
	targets: z.array(selection.shape.target).min(1),
	organizationId: id,
	allowedPersonId: id,
	deniedPersonId: id,
	checks: z.array(selection).min(1),
});
const token = z.string().regex(/^[A-Za-z0-9._~+/-]+=*$/);
const credentials = z.strictObject({ allowed: token, denied: token });
const apps = "/api/solution-apps";

class ProofFailure extends Error {}

function requireProof(condition, message) {
	if (!condition) throw new ProofFailure(message);
}

async function verifyActor(post, actor, organizationId, personId) {
	const session = await post(
		actor,
		"/host.session.v1.SessionService/Current",
		{},
	);
	const who = session.body;
	requireProof(
		session.status === 200 &&
			who?.personId === personId &&
			who.organizationId === organizationId &&
			!who.castTeamId &&
			!who.roleView?.length,
		`${actor} session does not match`,
	);
	const held = await post(
		actor,
		"/host.installation.v1.InstallationService/ListHeld",
		{ organizationId },
	);
	requireProof(
		held.status === 200 && Array.isArray(held.body?.installations),
		`${actor} installation inventory unavailable`,
	);
	return held.body.installations;
}

function refused(reply, stage) {
	requireProof(
		reply.status === 403 &&
			isDeepStrictEqual(reply.body, { error: "App access denied." }),
		`${stage} expected app denial, got HTTP ${reply.status}`,
	);
}

export async function checkPermissions(input, post) {
	const parsed = plan.safeParse(input);
	requireProof(parsed.success, "invalid permission plan");
	const { organizationId, allowedPersonId, deniedPersonId, checks, targets } =
		parsed.data;
	const covered = new Set(checks.map((check) => check.target));
	requireProof(
		targets.length === covered.size &&
			isDeepStrictEqual(new Set(targets), covered),
		"permission checks do not match the solution inventory",
	);
	requireProof(
		allowedPersonId !== deniedPersonId,
		"two different people required",
	);
	const positive = await verifyActor(
		post,
		"allowed",
		organizationId,
		allowedPersonId,
	);
	const negative = await verifyActor(
		post,
		"denied",
		organizationId,
		deniedPersonId,
	);

	for (const [index, check] of checks.entries()) {
		const { target, installationId, digest, app, operation, expected } = check;
		const label = `check ${index + 1} (${target}/${app})`;
		// An outsider with no installation rights would give a false positive.
		for (const list of [positive, negative]) {
			requireProof(
				list.some(
					({ installation: i, roles }) =>
						i?.id === installationId &&
						i.target === target &&
						i.organizationId === organizationId &&
						i.status === "STATUS_ACTIVE" &&
						isDeepStrictEqual(roles, ["user"]),
				),
				`${label} both people need the active installation user role`,
			);
		}
		const open = appRequest.parse({ kind: "open", installationId, app });
		const opened = await post("allowed", apps, open);
		const access = appAccess.safeParse(opened.body);
		requireProof(
			opened.status === 200 && access.success,
			`${label} open failed (HTTP ${opened.status})`,
		);
		const view = access.data;
		const [selected] = view.apps;
		requireProof(
			view.protected &&
				!view.manager &&
				view.target === target &&
				view.digest === digest &&
				view.installationId === installationId &&
				view.revision > 0 &&
				view.apps.length === 1 &&
				selected.name === app &&
				selected.user &&
				!selected.admin &&
				!selected.suspended,
			`${label} wrong release or app access`,
		);
		const matches = selected.actions.filter((a) => a.operation === operation);
		requireProof(
			matches.length === 1 && matches[0].ticket,
			`${label} expected one ticketed operation`,
		);
		refused(await post("denied", apps, open), `${label} ungranted member`);
		const run = appRequest.parse({
			kind: "run",
			installationId,
			app,
			operation,
			digest,
			revision: view.revision,
			ticket: matches[0].ticket,
		});
		const read = await post("allowed", apps, run);
		requireProof(
			read.status === 200 && isDeepStrictEqual(read.body, expected),
			`${label} fixture result mismatch (HTTP ${read.status})`,
		);
		refused(await post("allowed", apps, run), `${label} ticket replay`);
	}
	return checks.length;
}

// An empty document establishes the browser origin without giving product
// scripts access to either test session. Only this document is synthetic.
export async function browserPost(browser, origin, secrets) {
	const url = new URL(origin);
	requireProof(
		url.origin === origin &&
			(url.protocol === "https:" ||
				(url.protocol === "http:" &&
					["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))),
		"expected HTTPS frontend origin or local loopback",
	);
	const actors = {};
	for (const actor of ["allowed", "denied"]) {
		const page = await browser.newPage({ serviceWorkers: "block" });
		await page.route(
			url.href,
			(route) =>
				route.fulfill({
					contentType: "text/html",
					body: '<!doctype html><link rel="icon" href="data:,">',
				}),
			{ times: 1 },
		);
		await page.goto(url.href);
		actors[actor] = page;
	}
	return (actor, path, body) =>
		actors[actor].evaluate(
			async ({ path, body, bearer, connect }) => {
				const response = await fetch(path, {
					method: "POST",
					redirect: "error",
					mode: "same-origin",
					credentials: "omit",
					cache: "no-store",
					headers: {
						"content-type": "application/json",
						authorization: `Bearer ${bearer}`,
						...(connect ? { "Connect-Protocol-Version": "1" } : {}),
					},
					body: JSON.stringify(body),
					signal: AbortSignal.timeout(30000),
				});
				if (
					response.headers.get("content-type")?.split(";")[0] !==
						"application/json" ||
					(!connect &&
						!response.headers.get("cache-control")?.includes("no-store"))
				) {
					throw new Error("unexpected response headers");
				}
				return { status: response.status, body: await response.json() };
			},
			{ path, body, bearer: secrets[actor], connect: path !== apps },
		);
}

async function main() {
	const [origin, file, ...targets] = process.argv.slice(2);
	const input = JSON.parse(readFileSync(file, "utf8"));
	const secrets = credentials.parse(JSON.parse(readFileSync(0, "utf8")));
	const { chromium } = await import("@playwright/test");
	const browser = await chromium.launch({ channel: "chrome" });
	try {
		const post = await browserPost(browser, origin, secrets);
		const count = await checkPermissions({ ...input, targets }, post);
		console.log(`PASS ${count} permission checks (read, denial, replay)`);
	} finally {
		await browser.close();
	}
}

if (
	process.argv[1] &&
	pathToFileURL(process.argv[1]).href === import.meta.url
) {
	main().catch((error) => {
		// Never print raw Playwright, validation or upstream errors.
		console.error(
			error instanceof ProofFailure
				? error.message
				: "Permission check failed. Check inputs, browser and frontend connectivity.",
		);
		process.exitCode = 1;
	});
}
