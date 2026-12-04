import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createWriteStream } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InvalidGrantError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { UnauthorizedError, refreshAuthorization } from "@modelcontextprotocol/sdk/client/auth.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { approve } from "./consent.mjs";
import { chromium } from "playwright";

const clientID = "qualification";
const tool = "solution_overview";

const execute = promisify(execFile);

async function ready(root, run) {
	const deadline = Date.now() + 40 * 60_000;
	const workspace = join(root, basename(root).toLowerCase());
	while (Date.now() < deadline) {
		if (run.exitCode !== null || run.signalCode) throw new Error("Codefly exited during startup");
		try {
			const { stdout } = await execute(process.env.CODEFLY_BINARY || "codefly",
				["show", "network", "--json", "--naming-scope", basename(root)], { cwd: workspace });
			const frontend = JSON.parse(stdout).services.find(it => it.service === "platform-host/frontend");
			const endpoint = frontend?.endpoints.find(it => it.name === "http");
			if (endpoint) {
				const resource = new URL("/api/solutions/mcp-proof/proxy/mcp", endpoint.native);
				const response = await fetch(resource, { signal: AbortSignal.timeout(5_000) });
				await response.body?.cancel();
				if (response.status === 401) return resource;
			}
		} catch (error) {
			// The workspace, its composed modules and its listener arrive in order.
			if (!(error.code === "ENOENT" || error.code === 1 || error instanceof TypeError || error.name === "TimeoutError")) throw error;
		}
		await delay(3_000);
	}
	throw new Error("The composed gateway did not challenge for the MCP resource");
}

// Each person has a separate browser context, client state, PKCE verifier and token set.
async function authorize(browser, resource, name, redirect) {
	const context = await browser.newContext();
	try {
		const state = randomUUID();
		let tokens, verifier, authorization;
		const provider = {
			redirectUrl: redirect,
			clientMetadata: { redirect_uris: [redirect], token_endpoint_auth_method: "none" },
			clientInformation: () => ({ client_id: clientID }),
			state: () => state,
			tokens: () => tokens,
			saveTokens: value => { tokens = value; },
			saveCodeVerifier: value => { verifier = value; },
			codeVerifier: () => verifier,
			redirectToAuthorization: url => { authorization = url; },
		};
		const transport = new StreamableHTTPClientTransport(resource, { authProvider: provider });
		const newClient = () => new Client({ name: clientID, version: "1" });
		const client = newClient();
		await assert.rejects(client.connect(transport), UnauthorizedError);
		assert.equal(authorization.origin, resource.origin);
		assert.equal(authorization.searchParams.get("resource"), resource.href);
		assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
		const params = await approve(context, authorization, name, resource, redirect);
		assert.ok(params.get("state") === state, "callback state mismatch");
		assert.equal(params.get("iss"), resource.origin);
		assert.ok(params.get("code"), "missing authorization code");
		await transport.finishAuth(params.get("code"));
		assert.ok(tokens.access_token && tokens.refresh_token, "missing access or refresh token");
		return { provider, newClient };
	} finally {
		await context.close();
	}
}

test("a solution MCP client signs in, refreshes and acts only with installation access", { timeout: 45 * 60_000 }, async t => {
	const root = await mkdtemp(join(tmpdir(), "host-mcp-"));
	const callback = createServer((req, res) => {
		res.writeHead(200, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
		res.end("You can close this window.");
	});
	callback.listen(0, "127.0.0.1");
	await once(callback, "listening");
	t.after(() => callback.close());
	const clientOrigin = `http://127.0.0.1:${callback.address().port}`;
	const log = createWriteStream(join(root, "composition.log"), { mode: 0o600 });
	const run = spawn("bash", [fileURLToPath(new URL("./compose.sh", import.meta.url)), root, clientOrigin], {
		stdio: ["ignore", "pipe", "pipe"],
	});
	run.stdout.pipe(log, { end: false });
	run.stderr.pipe(log, { end: false });
	const exited = once(run, "exit");
	let passed = false;
	t.after(async () => {
		if (run.exitCode === null && !run.signalCode) run.kill("SIGINT");
		await exited;
		log.end();
		if (passed) {
			const cwd = join(root, basename(root).toLowerCase());
			const cli = process.env.CODEFLY_BINARY || "codefly";
			// This workspace has a unique name and only this test's run.
			await execute(cli, ["clear", "--keep-processes"], { cwd });
			await execute(cli, ["clear", "--older-than", "1s"], { cwd });
			await rm(root, { recursive: true, force: true });
		} else {
			t.diagnostic(`Composition retained at ${root}; its log is private.`);
		}
	});

	const resource = await ready(root, run);
	const challenge = await fetch(resource);
	assert.equal(challenge.status, 401);
	const metadataURL = /resource_metadata="([^"]+)"/.exec(challenge.headers.get("www-authenticate"))?.[1];
	assert.equal(new URL(metadataURL).origin, resource.origin);
	const metadata = await (await fetch(metadataURL)).json();
	assert.equal(metadata.resource, resource.href);
	assert.deepEqual(metadata.authorization_servers, [resource.origin]);
	const discovery = await fetch(new URL("/.well-known/oauth-protected-resource" + resource.pathname, resource));
	assert.equal(discovery.status, 200);
	assert.deepEqual(await discovery.json(), metadata);
	const issuer = await (await fetch(new URL("/.well-known/oauth-authorization-server", resource))).json();
	assert.equal(issuer.issuer, resource.origin);

	const browser = await chromium.launch();
	t.after(() => browser.close());
	const redirect = clientOrigin + "/callback";
	const carol = await authorize(browser, resource, "Carol Davis", redirect);
	const initial = carol.provider.tokens();
	const rotated = await refreshAuthorization(resource.origin, {
		metadata: issuer, clientInformation: carol.provider.clientInformation(),
		refreshToken: initial.refresh_token, resource,
	});
	assert.ok(rotated.refresh_token && rotated.refresh_token !== initial.refresh_token, "refresh token did not rotate");
	carol.provider.saveTokens(rotated);
	// The gateway can challenge before Accounts finishes the fixture's install step.
	let client;
	const deadline = Date.now() + 120_000;
	for (;;) {
		client = carol.newClient();
		try {
			await client.connect(new StreamableHTTPClientTransport(resource, { authProvider: carol.provider }));
			break;
		} catch (error) {
			await client.close();
			if (error.code !== 403 || Date.now() > deadline) throw error;
			await delay(2_000);
		}
	}
	t.after(() => client.close());
	assert.deepEqual((await client.listTools()).tools.map(it => it.name), [tool]);
	const result = await client.callTool({ name: tool, arguments: {} });
	assert.ok(!result.isError);
	assert.equal(result.structuredContent?.solution, "mcp-proof");
	const hostAPI = await fetch(new URL("/v1/users", resource), {
		headers: { authorization: `Bearer ${rotated.access_token}` },
	});
	assert.ok([401, 403].includes(hostAPI.status), `host API returned ${hostAPI.status}`);

	const bob = await authorize(browser, resource, "Bob Williams", redirect);
	// Inspect the actual HTTP denial before an SDK can initiate another sign-in.
	const denied = await fetch(resource, {
		method: "POST",
		headers: { authorization: `Bearer ${bob.provider.tokens().access_token}`,
			"content-type": "application/json", accept: "application/json, text/event-stream" },
		body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
	});
	assert.equal(denied.status, 403);
	await assert.rejects(refreshAuthorization(resource.origin, {
		metadata: issuer, clientInformation: carol.provider.clientInformation(),
		refreshToken: initial.refresh_token, resource,
	}), InvalidGrantError);
	passed = true;
});
