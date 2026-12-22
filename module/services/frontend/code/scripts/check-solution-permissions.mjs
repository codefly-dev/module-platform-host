// Run from a trusted operator checkout. Only the public frontend handles requests.
// Each row is a known, approved read of a deterministic non-sensitive fixture.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { appAccess, appRequest } from "../src/solutions/solution-apps.ts";

const id = z.string().trim().min(1);
const selection = z
	.strictObject({
		target: appAccess.shape.target,
		installationId: id,
		digest: id,
		app: appAccess.shape.apps.element.shape.name,
		operation: id,
		verifyReadTime: z.literal(true).optional(),
		expected: z
			.record(z.string(), z.json())
			.refine((v) => Object.keys(v).length > 0),
	})
	.refine(
		(c) => !c.verifyReadTime || !Object.hasOwn(c.expected, "readUnixMillis"),
	);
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

function parsePlan(input) {
	const parsed = plan.safeParse(input);
	requireProof(parsed.success, "invalid permission plan");
	const { allowedPersonId, deniedPersonId, checks, targets } = parsed.data;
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
	return parsed.data;
}

// A protobuf int64 read timestamp is a decimal string. Only this one
// top-level field may be checked against the actual request interval.
function matchesFixture(check, body, start, end) {
	if (!check.verifyReadTime) return isDeepStrictEqual(body, check.expected);
	const value = body?.readUnixMillis;
	if (typeof value !== "string" || !/^[1-9][0-9]{0,15}$/.test(value))
		return false;
	const time = Number(value);
	return (
		Number.isSafeInteger(time) &&
		time >= start &&
		time <= end &&
		isDeepStrictEqual(body, { ...check.expected, readUnixMillis: value })
	);
}

// Opening an app issues tickets for all its bound actions. Compare the
// whole set before each read. A label without a ticket is display-only.
function appKey({ target, installationId, digest, app }) {
	return JSON.stringify([target, installationId, digest, app]);
}

function plannedOperations(checks) {
	const byApp = new Map();
	for (const check of checks) {
		const key = appKey(check);
		if (!byApp.has(key)) byApp.set(key, new Set());
		byApp.get(key).add(check.operation);
	}
	return byApp;
}

export async function checkPermissions(input, post) {
	const { organizationId, allowedPersonId, deniedPersonId, checks } =
		parsePlan(input);
	const planned = plannedOperations(checks);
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
		const { target, installationId, digest, app, operation } = check;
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
		const ticketed = selected.actions
			.filter((action) => action.ticket)
			.map((action) => action.operation);
		const expected = planned.get(appKey(check));
		requireProof(
			ticketed.length === expected.size &&
				isDeepStrictEqual(new Set(ticketed), expected),
			`${label} ticketed operations do not match the plan`,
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
		const start = Date.now();
		const read = await post("allowed", apps, run);
		const end = Date.now();
		requireProof(
			read.status === 200 && matchesFixture(check, read.body, start, end),
			`${label} fixture result mismatch (HTTP ${read.status})`,
		);
		refused(await post("allowed", apps, run), `${label} ticket replay`);
	}
	return checks.length;
}

// Hold the delivery constant across organizations. Distinct expected data
// makes a response from the wrong installation observable even on HTTP 200.
export async function checkIsolation(first, second, postFirst, postSecond) {
	const a = parsePlan(first);
	const b = parsePlan(second);
	requireProof(
		a.organizationId !== b.organizationId &&
			new Set([
				a.allowedPersonId,
				a.deniedPersonId,
				b.allowedPersonId,
				b.deniedPersonId,
			]).size === 4,
		"two organizations and four different people required",
	);
	const key = (c) => JSON.stringify([c.target, c.app, c.operation]);
	// Read times alone do not distinguish tenant data, even in exact fixtures.
	const tenantData = (data) => ({ ...data, readUnixMillis: undefined });
	const byOperation = new Map(b.checks.map((c) => [key(c), c]));
	const installations = new Set(b.checks.map((c) => c.installationId));
	requireProof(
		byOperation.size === b.checks.length && a.checks.length === b.checks.length,
		"expected one paired check per operation",
	);
	for (const check of a.checks) {
		const other = byOperation.get(key(check));
		requireProof(
			other &&
				other.digest === check.digest &&
				other.verifyReadTime === check.verifyReadTime &&
				!installations.has(check.installationId) &&
				!isDeepStrictEqual(
					tenantData(check.expected),
					tenantData(other.expected),
				),
			"expected matching operations and releases with distinct installations and results",
		);
		byOperation.delete(key(check));
	}

	await checkPermissions(a, postFirst);
	await checkPermissions(b, postSecond);
	for (const [post, foreign] of [
		[postFirst, b],
		[postSecond, a],
	]) {
		for (const { installationId, app, target } of foreign.checks) {
			for (const query of [
				{ kind: "inspect", installationId },
				{ kind: "open", installationId, app },
			]) {
				refused(
					await post("allowed", apps, appRequest.parse(query)),
					`${target}/${app} foreign ${query.kind}`,
				);
			}
		}
	}
	return a.checks.length;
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
	const args = process.argv.slice(2);
	const paired = args[0] === "--two-tenants";
	if (paired) args.shift();
	const origin = args.shift();
	const first = JSON.parse(readFileSync(args.shift(), "utf8"));
	const second = paired
		? JSON.parse(readFileSync(args.shift(), "utf8"))
		: undefined;
	const targets = args;
	const input = JSON.parse(readFileSync(0, "utf8"));
	const secrets = paired
		? z.tuple([credentials, credentials]).parse(input)
		: [credentials.parse(input)];
	const { chromium } = await import("@playwright/test");
	const browser = await chromium.launch({ channel: "chrome" });
	try {
		const post = await browserPost(browser, origin, secrets[0]);
		if (paired) {
			const otherPost = await browserPost(browser, origin, secrets[1]);
			const count = await checkIsolation(
				{ ...first, targets },
				{ ...second, targets },
				post,
				otherPost,
			);
			console.log(
				`PASS ${count} paired checks (two organizations, read, denial, replay, isolation)`,
			);
		} else {
			const count = await checkPermissions({ ...first, targets }, post);
			console.log(
				`PASS ${count} permission checks (one organization, read, denial, replay)`,
			);
		}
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
