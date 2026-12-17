import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatasourceStatus } from "@codefly-dev/saas-sdk";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DatasourcesPanel } from "../datasources-panel.js";
import { createDatasourceClient } from "../gateway.js";
import { onSourceSyncRequested } from "../sync-requests.js";

import { repositoryProvider } from "../../../stories/catalog-fixtures.js";

const gatewayCatalog = JSON.parse(
	readFileSync(
		resolve(
			__dirname,
			"../../../../../../../accounts/generated/gateway-routes.json",
		),
		"utf8",
	),
);
const gatewayProcedures = new Set<string>(
	gatewayCatalog.routes
		.filter(
			(route: { protocol: string; method: string; match: string }) =>
				route.protocol === "GATEWAY_PROTOCOL_CONNECT" &&
				route.method === "POST" &&
				route.match === "GATEWAY_MATCH_EXACT",
		)
		.map((route: { path: string }) => route.path),
);

function expectRoutable(url: string) {
	const procedure = url.slice(url.lastIndexOf("/saas.accounts.v1."));
	expect(
		gatewayProcedures.has(procedure),
		`Gateway has no POST route for ${procedure}`,
	).toBe(true);
}

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
});

interface FetchReply {
	status: number;
	body: unknown;
}

function reply(body: unknown, status = 200): FetchReply {
	return { status, body };
}

// A Connect unary 401 — the shape the gateway returns when the bearer token has
// expired or is missing. connect-web reads `code` and raises Code.Unauthenticated.
function unauthorized(): FetchReply {
	return {
		status: 401,
		body: { code: "unauthenticated", message: "token expired" },
	};
}

interface FetchCall {
	url: string;
	/** Snapshotted at call time — the interceptor mutates req.header in place on retry. */
	authorization: string | null;
	body: unknown;
}

function stubFetchSequence(replies: FetchReply[]): { calls: FetchCall[] } {
	const calls: FetchCall[] = [];
	let i = 0;
	vi.stubGlobal(
		"fetch",
		vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
			expect(init.method).toBe("POST");
			expectRoutable(String(input));
			calls.push({
				url: String(input),
				body: JSON.parse(
					typeof init.body === "string"
						? init.body
						: new TextDecoder().decode(init.body as Uint8Array),
				),
				authorization: new Headers(init.headers).get("authorization"),
			});
			const r = replies[Math.min(i, replies.length - 1)];
			i += 1;
			return new Response(JSON.stringify(r.body), {
				status: r.status,
				headers: { "content-type": "application/json" },
			});
		}),
	);
	return { calls };
}

function stubFetch(responseBody: unknown): { calls: FetchCall[] } {
	return stubFetchSequence([reply(responseBody)]);
}

const oneSource = {
	datasources: [
		{
			id: "ds-1",
			orgId: "org-1",
			provider: "DATASOURCE_PROVIDER_GITHUB",
			github: { repo: "codefly-dev/module-platform-host", paths: ["docs/"] },
			boundaryNodeId: "11111111-1111-1111-1111-111111111111",
			boundaryLabel: "handbook",
			status: "DATASOURCE_STATUS_ACTIVE",
			webhookConfigured: true,
			lastIngestedAt: "2026-09-08T11:30:00Z",
			lastIngestedCommit: "9f2c1ab7d4e5f60718293a4b5c6d7e8f90a1b2c3",
		},
	],
};

describe("createDatasourceClient", () => {
	it("rejects missing and internal procedures in the route gate", () => {
		expect(() =>
			expectRoutable("/saas.accounts.v1.ScopeService/ListAccessibleScopes"),
		).toThrow();
		expect(() =>
			expectRoutable(
				"/saas.accounts.v1.PermissionService/ListAccessibleScopes",
			),
		).toThrow();
		expectRoutable(
			"/saas.accounts.v1.AccessibleScopeService/ListMyAccessibleScopes",
		);
	});

	it("routes every datasource operation emitted by the SDK", async () => {
		const { calls } = stubFetch({});
		const client = createDatasourceClient({
			apiBase: "/api/solutions/example/proxy",
			getAccessToken: () => "test-token",
			contentResource: "example-records",
		});
		const operations = {
			getCatalog: () => client.getCatalog!(),
			addSource: () =>
				client.addSource!({
					orgId: "org-1",
					provider: repositoryProvider,
					config: { repo: "acme/example" },
					targetCollection: "Example",
					credential: { kind: "none" },
				}),
			listSources: () => client.listSources("org-1"),
			listAccessibleScopes: () => client.listAccessibleScopes!("org-1"),
			listActivity: () => client.listActivity!("org-1", "ds-1"),
			addGitHubSource: () =>
				client.addGitHubSource({
					orgId: "org-1",
					repo: "acme/example",
					paths: [],
					branch: "main",
					targetCollection: "Example",
					webhookSecret: "",
				}),
			addPersonalApiSource: () =>
				client.addPersonalApiSource!({
					orgId: "org-1",
					baseUrl: "https://api.example.com",
					targetCollection: "Example",
				}).catch(() => undefined),
			declareSourceOperations: () =>
				client.declareSourceOperations!("org-1", "ds-1", []),
			beginGitHubAppSetup: () => client.beginGitHubAppSetup!("org-1"),
			completeGitHubAppSetup: () =>
				client.completeGitHubAppSetup!("org-1", "state-1", "42", "oauth-1"),
			migrateGitHubSourceToApp: () =>
				client.migrateGitHubSourceToApp!("org-1", "ds-1"),
			reconcileSource: () =>
				client.reconcileSource("org-1", "ds-1", "effect-1"),
			lookupReconcileSource: () => client.lookupReconcileSource("effect-1"),
			reconnectSource: () => client.reconnectSource!("org-1", "ds-1"),
			removeSourceCredential: () =>
				client.removeSourceCredential!("org-1", "ds-1"),
			getSourceSync: () => client.getSourceSync!("org-1", "ds-1"),
			updateSource: () =>
				client.updateSource!({
					orgId: "org-1",
					id: "ds-1",
					branch: "release",
					paths: ["docs/"],
					expected: { branch: "main", paths: [], fileExtensions: [] },
				}),
			deleteSource: () => client.deleteSource("org-1", "ds-1"),
			addObjectStorageSource: () =>
				client.addObjectStorageSource!({
					orgId: "org-1",
					endpoint: "https://store.example.com",
					region: "us-east-1",
					bucket: "acme-docs",
					prefix: "kb/",
					includePatterns: ["^guides/"],
					excludePatterns: [],
					fileExtensions: [],
					accessKeyId: "AKIAEXAMPLE",
					secretAccessKey: "secret",
					targetCollection: "Example",
				}),
			// The stub answers {} to everything; an operation whose answer must
			// carry a record rejects on it, after the call this test counts.
			beginAccountLink: () =>
				client.beginAccountLink!(
					"org-1",
					"github",
					"https://host.example.com/",
				),
			completeAccountLink: () =>
				client.completeAccountLink!("org-1", "dl.s", "c").catch(
					() => undefined,
				),
			listMyAccountLinks: () => client.listMyAccountLinks!("org-1"),
			deleteAccountLink: () => client.deleteAccountLink!("org-1", "l1"),
			getDirectory: () => client.getDirectory!("org-1"),
			bindGroup: () =>
				client.bindGroup!("org-1", "github", "acme/x", "t1").catch(
					() => undefined,
				),
			unbindGroup: () => client.unbindGroup!("org-1", "b1"),
			claimDomain: () =>
				client.claimDomain!("org-1", "example.com").catch(() => undefined),
			verifyDomain: () =>
				client.verifyDomain!("org-1", "d1").catch(() => undefined),
			deleteDomain: () => client.deleteDomain!("org-1", "d1"),
		} satisfies Partial<Record<keyof typeof client, () => Promise<unknown>>>;
		expect(Object.keys(operations).sort()).toEqual(Object.keys(client).sort());
		for (const operation of Object.values(operations)) {
			const before = calls.length;
			await operation();
			expect(calls.length).toBeGreaterThan(before);
		}
	});

	it("announces every sync it enqueues, so a progress view watches closely at once", async () => {
		stubFetchSequence([
			reply({ jobId: "job-1" }),
			reply({ datasource: { id: "ds-new" } }),
		]);
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});
		const heard: string[] = [];
		const stop = onSourceSyncRequested((id) => heard.push(id));
		const failing = onSourceSyncRequested(() => {
			throw new Error("a listener's failure is its own");
		});
		await client.reconcileSource("org-1", "ds-1", "effect-1");
		await client.addGitHubSource({
			orgId: "org-1",
			repo: "acme/example",
			paths: [],
			branch: "",
			targetCollection: "Example",
			webhookSecret: "",
		});
		stop();
		failing();
		await client.reconcileSource("org-1", "ds-1", "effect-2").catch(() => {});
		expect(heard).toEqual(["ds-1", "ds-new"]);
	});

	it("reads a source's latest sync as the host's typed phases", async () => {
		const { calls } = stubFetch({
			jobId: "22222222-2222-2222-2222-222222222222",
			state: "JOB_STATE_RETRYING",
			progress: {
				phase: "SOURCE_SYNC_PHASE_QUEUED",
				trigger: "SOURCE_SYNC_TRIGGER_MANUAL",
				queuedAt: "2026-09-26T12:00:00Z",
				fetchingAt: "2026-09-26T12:00:01Z",
				attempt: 1,
				maxAttempts: 24,
				failure: {
					reason: "SOURCE_SYNC_FAILURE_REASON_RATE_LIMITED",
					code: "datasource.github_unauthenticated_rate_limited",
					message: "GitHub rate limited the request.",
					retrying: true,
					retryAt: "2026-09-26T13:00:00Z",
				},
			},
		});
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const sync = await client.getSourceSync!("org-1", "ds-1");

		expect(calls[0].url).toContain(
			"/api/solutions/guides/proxy/saas.accounts.v1.DatasourceService/GetSourceSync",
		);
		// No job id asks for the latest sync, whatever started it.
		expect(calls[0].body).toEqual({ orgId: "org-1", sourceId: "ds-1" });
		expect(sync).toEqual({
			jobId: "22222222-2222-2222-2222-222222222222",
			phase: "queued",
			trigger: "manual",
			queuedAt: "2026-09-26T12:00:00.000Z",
			fetchingAt: "2026-09-26T12:00:01.000Z",
			compiledAt: undefined,
			handedOffAt: undefined,
			finishedAt: undefined,
			attempt: 1,
			maxAttempts: 24,
			failure: {
				reason: "rate_limited",
				code: "datasource.github_unauthenticated_rate_limited",
				message: "GitHub rate limited the request.",
				retrying: true,
				retryAt: "2026-09-26T13:00:00.000Z",
			},
		});
	});

	it("reports the compiled change set, and no sync yet as undefined", async () => {
		stubFetchSequence([
			reply({
				jobId: "22222222-2222-2222-2222-222222222222",
				state: "JOB_STATE_SUCCEEDED",
				progress: {
					phase: "SOURCE_SYNC_PHASE_DONE",
					trigger: "SOURCE_SYNC_TRIGGER_MANUAL",
					changes: {
						files: 42,
						splitKnown: true,
						snapshot: true,
						commit: "c1",
					},
				},
			}),
			reply({ code: "not_found", message: "datasource: sync not found" }, 404),
		]);
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const done = await client.getSourceSync!("org-1", "ds-1");
		expect(done?.phase).toBe("done");
		// A zero the wire omits is still a count: nothing added, modified or deleted.
		expect(done?.changes).toEqual({
			files: 42,
			added: 0,
			modified: 0,
			deleted: 0,
			splitKnown: true,
			snapshot: true,
			commit: "c1",
		});
		await expect(
			client.getSourceSync!("org-1", "ds-2"),
		).resolves.toBeUndefined();
	});

	it("calls the live DatasourceService through the gateway with the host token", async () => {
		const { calls } = stubFetch(oneSource);
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const sources = await client.listSources("org-1");

		expect(sources).toEqual([
			{
				id: "ds-1",
				orgId: "org-1",
				provider: "github",
				repo: "codefly-dev/module-platform-host",
				paths: ["docs/"],
				branch: "",
				fileExtensions: [],
				boundaryNodeId: "11111111-1111-1111-1111-111111111111",
				boundaryLabel: "handbook",
				webhookConfigured: true,
				status: "active",
				lastSyncedAt: undefined,
				lastIngestedAt: "2026-09-08T11:30:00.000Z",
				lastIngestedCommit: "9f2c1ab7d4e5f60718293a4b5c6d7e8f90a1b2c3",
				createdAt: undefined,
			},
		]);
		expect(calls).toHaveLength(1);
		expect(calls[0].url).toContain(
			"/api/solutions/guides/proxy/saas.accounts.v1.DatasourceService/ListSources",
		);
		expect(calls[0].authorization).toBe("Bearer test-token");
	});

	it("leaves the ingest provenance unset before the first delivery lands", async () => {
		// The wire carries an empty string, not an absent field, for a commit that
		// has never been set; the view must not render it as a real commit.
		const [source] = oneSource.datasources;
		stubFetch({
			datasources: [
				{ ...source, lastIngestedAt: undefined, lastIngestedCommit: "" },
			],
		});
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const [view] = await client.listSources("org-1");

		expect(view.lastIngestedAt).toBeUndefined();
		expect(view.lastIngestedCommit).toBeUndefined();
	});

	it("carries a degraded source and its reason across the boundary", async () => {
		// Collapsing DEGRADED into "unknown" and dropping the reason is what made
		// the tenant-readable reason unreadable.
		const [source] = oneSource.datasources;
		stubFetch({
			datasources: [
				{
					...source,
					status: "DATASOURCE_STATUS_DEGRADED",
					statusReason:
						"snapshot manifest is 12582912 bytes, over the 8388608-byte ingest limit",
				},
			],
		});
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const [view] = await client.listSources("org-1");

		expect(view.status).toBe("degraded");
		expect(view.statusReason).toBe(
			"snapshot manifest is 12582912 bytes, over the 8388608-byte ingest limit",
		);
	});

	it("maps every status the wire can carry to a named state", async () => {
		// The server pins its own switch over every stored status
		// (TestDatasourceStatusToProto_MapsEveryStoredStatus). Without the same
		// pin here, a status added to the enum and left unmapped reaches a tenant
		// as "Unknown" with no test failing — which is how DEGRADED arrived.
		const [source] = oneSource.datasources;
		const statuses = Object.values(DatasourceStatus).filter(
			(value): value is DatasourceStatus =>
				typeof value === "number" && value !== DatasourceStatus.UNSPECIFIED,
		);
		expect(statuses.length).toBeGreaterThan(0);

		for (const status of statuses) {
			stubFetch({ datasources: [{ ...source, status }] });
			const client = createDatasourceClient({
				apiBase: "/api/solutions/guides/proxy",
				getAccessToken: () => "test-token",
			});

			const [view] = await client.listSources("org-1");

			expect(view.status, `unmapped DatasourceStatus ${status}`).not.toBe(
				"unknown",
			);
		}
	});

	it("flags a source the host reports off the connector envelope", async () => {
		const [source] = oneSource.datasources;
		stubFetch({
			datasources: [
				{
					...source,
					conformant: false,
					conformanceGap: "no cursor and no deletions",
				},
			],
		});
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const [view] = await client.listSources("org-1");

		expect(view.conformant).toBe(false);
		expect(view.conformanceGap).toBe("no cursor and no deletions");
	});

	it("does not flag a source from a host that sends no conformance", async () => {
		// Proto3 omits a false bool, so an older host's source decodes with
		// conformant=false; only the gap says a provider is off the envelope.
		const [source] = oneSource.datasources;
		stubFetch({ datasources: [{ ...source }] });
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const [view] = await client.listSources("org-1");

		expect(view.conformant).toBeUndefined();
		expect(view.conformanceGap).toBeUndefined();
	});

	it("leaves the reason unset for a source that never left active", async () => {
		// The wire carries an empty string, not an absent field.
		const [source] = oneSource.datasources;
		stubFetch({ datasources: [{ ...source, statusReason: "" }] });
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "test-token",
		});

		const [view] = await client.listSources("org-1");

		expect(view.status).toBe("active");
		expect(view.statusReason).toBeUndefined();
	});

	it("reads the current token on each request", async () => {
		const { calls } = stubFetch({ datasources: [] });
		let token = "first";
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => token,
		});

		await client.listSources("org-1");
		token = "second";
		await client.listSources("org-1");

		expect(calls[0].authorization).toBe("Bearer first");
		expect(calls[1].authorization).toBe("Bearer second");
	});

	it("refreshes and retries once when a request comes back Unauthenticated", async () => {
		const { calls } = stubFetchSequence([unauthorized(), reply(oneSource)]);
		const refreshAccessToken = vi.fn(async () => "fresh-token");
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "stale-token",
			refreshAccessToken,
		});

		const sources = await client.listSources("org-1");

		expect(sources).toHaveLength(1);
		expect(refreshAccessToken).toHaveBeenCalledTimes(1);
		expect(calls).toHaveLength(2);
		// First attempt carried the stale token; the retry carried the fresh one.
		expect(calls[0].authorization).toBe("Bearer stale-token");
		expect(calls[1].authorization).toBe("Bearer fresh-token");
	});

	it("recovers an initial 401 when no token was installed yet", async () => {
		const { calls } = stubFetchSequence([unauthorized(), reply(oneSource)]);
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => null,
			refreshAccessToken: async () => "fresh-token",
		});

		await expect(client.listSources("org-1")).resolves.toHaveLength(1);
		expect(calls[0].authorization).toBeNull();
		expect(calls[1].authorization).toBe("Bearer fresh-token");
	});

	it("does not retry a 401 without a refresh capability", async () => {
		stubFetchSequence([unauthorized()]);
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "stale-token",
		});

		await expect(client.listSources("org-1")).rejects.toThrow();
	});

	it("surfaces the original error when refresh yields no token", async () => {
		const client = createDatasourceClient({
			apiBase: "/api/solutions/guides/proxy",
			getAccessToken: () => "stale-token",
			refreshAccessToken: async () => null,
		});
		stubFetchSequence([unauthorized(), reply(oneSource)]);

		await expect(client.listSources("org-1")).rejects.toThrow();
	});
});

function claimsToken(claims: Record<string, unknown>): string {
	const body = btoa(JSON.stringify(claims))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
	return `header.${body}.signature`;
}

describe("DatasourcesPanel gateway binding", () => {
	it.each([
		["a member", { or: "member" }, false],
		["an organization admin", { or: "admin" }, true],
		["a platform super administrator", { pr: "super_admin" }, true],
	])(
		"offers %s the management controls only when their credential names the tier",
		async (_who, claims, manages) => {
			stubFetch({
				...oneSource,
				providers: [
					{
						provider: 1,
						connector: "github",
						displayName: "GitHub",
						acceptsNewSources: true,
						credentialModes: [1],
						configFields: [],
					},
				],
			});
			render(
				<DatasourcesPanel
					orgId="org-1"
					gateway={{
						apiBase: "/api/solutions/guides/proxy",
						getAccessToken: () => claimsToken(claims),
					}}
				/>,
			);
			await screen.findByText("codefly-dev/module-platform-host");
			if (manages)
				await screen.findByRole("region", { name: "Connect a source" });
			expect(!!screen.queryByRole("region", { name: "Connect a source" })).toBe(
				manages,
			);
			expect(!!screen.queryByRole("button", { name: /^Sync now / })).toBe(
				manages,
			);
			expect(!!screen.queryByRole("button", { name: /^Remove / })).toBe(
				manages,
			);
		},
	);

	it("self-wires its own React-Query provider and renders live sources", async () => {
		stubFetch(oneSource);

		// No external QueryClientProvider — the gateway-bound panel supplies one.
		render(
			<DatasourcesPanel
				orgId="org-1"
				gateway={{
					apiBase: "/api/solutions/guides/proxy",
					getAccessToken: () => "test-token",
				}}
			/>,
		);

		expect(
			await screen.findByText("codefly-dev/module-platform-host"),
		).toBeTruthy();
	});

	it("shows the empty state when the gateway returns no sources", async () => {
		stubFetch({ datasources: [] });

		render(
			<DatasourcesPanel
				orgId="org-1"
				gateway={{
					apiBase: "/api/solutions/guides/proxy",
					getAccessToken: () => null,
				}}
			/>,
		);

		await waitFor(() =>
			expect(screen.getByText("No sources yet")).toBeTruthy(),
		);
	});
});

it("exposes GitHub dispatch time as ingest provenance", async () => {
	const github = {
		...oneSource.datasources[0],
		lastIngestedAt: "2026-09-11T14:00:00Z",
	};
	stubFetch({ datasources: [github] });
	const client = createDatasourceClient({
		apiBase: "http://example.test",
		getAccessToken: () => "viewer",
	});
	const source = (await client.listSources("org-1"))[0];
	expect(source.lastSyncedAt).toBeUndefined();
	expect(source.lastIngestedAt).toBe("2026-09-11T14:00:00.000Z");
});
it("reads source-specific typed audit history", async () => {
	stubFetch({
		events: [
			{
				id: "a1",
				eventType: "saas.datasource.sync.completed",
				actorId: "worker",
				createdAt: "2026-09-11T14:00:00Z",
				payload: { processed: 45, job_id: "j1" },
			},
		],
	});
	const client = createDatasourceClient({
		apiBase: "http://example.test",
		getAccessToken: () => "viewer",
	});
	const events = await client.listActivity!("org-1", "s1");
	expect(events[0].fields).toEqual({ processed: 45, job_id: "j1" });
});

// A replacement credential now reaches `SyncSource` on ONE path, the reconnect,
// and that is the point of the method surviving the removal of "Sync now"'s use
// of it: a reconnect rebinds whose authority a source's syncs run under, which
// is not a reconcile and nothing makes idempotent.
it("serializes a replacement credential only for reconnect on the existing source", async () => {
	const { calls } = stubFetch({ jobId: "job-1" });
	const client = createDatasourceClient({
		apiBase: "http://example.test",
		getAccessToken: () => "viewer",
	});
	await expect(
		client.reconnectSource!("org-1", "source-1", "test-only-replacement"),
	).resolves.toBe("job-1");
	expect(calls[0].url).toContain(
		"saas.accounts.v1.DatasourceService/SyncSource",
	);
	expect(calls[0].body).toEqual({
		orgId: "org-1",
		id: "source-1",
		reconnect: true,
		accessToken: "test-only-replacement",
	});
});

it("asks for a reconnect, with or without a replacement credential", async () => {
	const { calls } = stubFetch({ jobId: "job-2" });
	const client = createDatasourceClient({
		apiBase: "http://example.test",
		getAccessToken: () => "viewer",
	});
	await expect(client.reconnectSource!("org-1", "source-1")).resolves.toBe(
		"job-2",
	);
	await client.reconnectSource!("org-1", "source-1", "test-only-replacement");
	expect(calls[0].url).toContain(
		"saas.accounts.v1.DatasourceService/SyncSource",
	);
	expect(calls[0].body).toEqual({
		orgId: "org-1",
		id: "source-1",
		reconnect: true,
	});
	expect(calls[1].body).toEqual({
		orgId: "org-1",
		id: "source-1",
		reconnect: true,
		accessToken: "test-only-replacement",
	});
});

it("connects to the selected node without deriving authority from its label", async () => {
	const { calls } = stubFetch({});
	const client = createDatasourceClient({
		apiBase: "/api/solutions/example/proxy",
		getAccessToken: () => "test-token",
	});
	await client.addGitHubSource({
		orgId: "org-1",
		repo: "acme/example",
		paths: [],
		branch: "main",
		targetCollection: "Example Collection",
		boundaryNodeId: "11111111-1111-1111-1111-111111111111",
		accessToken: "test-pat",
		webhookSecret: "",
	});
	expect(calls[0].body).toMatchObject({
		boundaryNodeId: "11111111-1111-1111-1111-111111111111",
	});
	expect(calls[0].body).not.toHaveProperty("collectionLabel");
});

it("carries a source file filter through the generated SDK", async () => {
	const { calls } = stubFetch({});
	const client = createDatasourceClient({
		apiBase: "/api/solutions/example/proxy",
		getAccessToken: () => "test-token",
	});
	await client.addGitHubSource({
		orgId: "org-1",
		repo: "acme/example",
		paths: ["docs/"],
		fileExtensions: [".md", ".mdx"],
		branch: "main",
		targetCollection: "Example Collection",
		accessToken: "test-pat",
		webhookSecret: "",
	});
	expect(calls[0].body).toMatchObject({
		paths: ["docs/"],
		fileExtensions: [".md", ".mdx"],
	});
});

it("cannot answer the scope question when the composition declares no content resource", async () => {
	// An empty scope list is a verdict — the panel renders it as the viewer
	// holding no read access — and an undeclared composition authorised nobody to
	// state one. Rejecting is what leaves the answer unresolved instead. The
	// method stays present: consumers of the published kit call it through the
	// optional-property `!`, so removing it would crash them rather than answer.
	const { calls } = stubFetch({});
	const client = createDatasourceClient({
		apiBase: "/api/solutions/example/proxy",
		getAccessToken: () => "test-token",
	});
	expect(client.listAccessibleScopes).toBeTypeOf("function");
	await expect(client.listAccessibleScopes!("org-1")).rejects.toThrow(
		/no collection content resource is declared/,
	);
	expect(calls).toHaveLength(0);
});

it("never tells an undeclared deployment's viewer they were refused", async () => {
	// End to end over the real gateway client: the panel must not render the
	// "No readable collection" verdict, nor "No access" on a source row, from a
	// lookup that never happened.
	const { calls } = stubFetch(oneSource);

	render(
		<DatasourcesPanel
			orgId="org-1"
			gateway={{
				apiBase: "/api/solutions/example/proxy",
				getAccessToken: () => "test-token",
			}}
		/>,
	);

	expect(
		await screen.findByText("codefly-dev/module-platform-host"),
	).toBeTruthy();
	expect(screen.queryByText(/can’t read any collection/)).toBeNull();
	expect(screen.queryByText(/No readable collection/)).toBeNull();
	expect(screen.queryByText("No access")).toBeNull();
	expect(
		calls.some((call) => call.url.includes("ListMyAccessibleScopes")),
	).toBe(false);
});

it("asks the permission service for the resource the composition declared", async () => {
	const { calls } = stubFetch({});
	const client = createDatasourceClient({
		apiBase: "/api/solutions/example/proxy",
		getAccessToken: () => "test-token",
		contentResource: "example-records",
	});
	await client.listAccessibleScopes!("org-1");
	expect(calls[0].body).toMatchObject({
		resourceType: "example-records",
		action: "read",
	});
});

it("reports which scopes the viewer reads only as a platform administrator", async () => {
	stubFetch({
		scopes: [
			{
				nodeId: "granted",
				label: "Granted",
				kind: "collection",
				basis: "ACCESS_BASIS_GRANT",
			},
			{
				nodeId: "platform",
				label: "Platform",
				kind: "collection",
				basis: "ACCESS_BASIS_PLATFORM_ADMINISTRATOR",
			},
			// A server that predates the basis reports none: that is not platform authority.
			{ nodeId: "unstated", label: "Unstated", kind: "collection" },
		],
	});
	const client = createDatasourceClient({
		apiBase: "/api/solutions/example/proxy",
		getAccessToken: () => "test-token",
		contentResource: "example-records",
	});
	const scopes = await client.listAccessibleScopes!("org-1");
	expect(
		Object.fromEntries(
			scopes.map((scope) => [scope.nodeId, scope.viaPlatformAdministrator]),
		),
	).toEqual({ granted: false, platform: true, unstated: false });
});

describe("generic OAuth api sources", () => {
	it("begins a link for the source it authorizes, and sends none for GitHub", async () => {
		const { calls } = stubFetch({
			authorizeUrl: "https://provider.example.com/authorize",
			state: "dl.s",
		});
		const client = createDatasourceClient({
			apiBase: "http://example.test",
			getAccessToken: () => "viewer",
		});
		await expect(
			client.beginAccountLink!(
				"org-1",
				"api",
				"https://host.example.com/connect",
				"ds-api",
			),
		).resolves.toEqual({
			authorizeUrl: "https://provider.example.com/authorize",
			state: "dl.s",
		});
		await client.beginAccountLink!(
			"org-1",
			"github",
			"https://host.example.com/settings",
		);
		expect(calls[0].body).toEqual({
			orgId: "org-1",
			connector: "api",
			redirectUri: "https://host.example.com/connect",
			sourceId: "ds-api",
		});
		// Exactly the request an existing caller sent before the source existed.
		expect(calls[1].body).toEqual({
			orgId: "org-1",
			connector: "github",
			redirectUri: "https://host.example.com/settings",
		});
	});

	it("creates the person's source with the authorization-code grant and no credential", async () => {
		const { calls } = stubFetch({
			datasource: {
				id: "ds-api",
				orgId: "org-1",
				provider: "DATASOURCE_PROVIDER_API",
				api: {
					baseUrl: "https://api.example.com",
					credentialKind: "API_CREDENTIAL_KIND_OAUTH2",
					oauth2: { grant: "GRANT_AUTHORIZATION_CODE" },
				},
				status: "DATASOURCE_STATUS_ACTIVE",
			},
		});
		const client = createDatasourceClient({
			apiBase: "http://example.test",
			getAccessToken: () => "viewer",
		});
		const source = await client.addPersonalApiSource!({
			orgId: "org-1",
			baseUrl: "https://api.example.com",
			targetCollection: "Example API",
		});
		expect(calls[0].url).toContain(
			"saas.accounts.v1.DatasourceService/AddSource",
		);
		expect(calls[0].body).toEqual({
			orgId: "org-1",
			provider: "DATASOURCE_PROVIDER_API",
			api: {
				baseUrl: "https://api.example.com",
				credentialKind: "API_CREDENTIAL_KIND_OAUTH2",
				oauth2: { grant: "GRANT_AUTHORIZATION_CODE" },
			},
			collectionLabel: "Example API",
		});
		expect(source).toMatchObject({
			id: "ds-api",
			provider: "api",
			api: {
				baseUrl: "https://api.example.com",
				resourcePath: "",
				credentialKind: "oauth2",
				oauth2Grant: "authorization_code",
			},
		});
	});

	it("names an api source's credential and grant, and a stored refresh token's default", async () => {
		stubFetch({
			datasources: [
				{
					id: "a",
					provider: "DATASOURCE_PROVIDER_API",
					api: {
						baseUrl: "https://a.example.com",
						credentialKind: "API_CREDENTIAL_KIND_BEARER",
					},
				},
				{
					id: "b",
					provider: "DATASOURCE_PROVIDER_API",
					api: {
						baseUrl: "https://b.example.com",
						credentialKind: "API_CREDENTIAL_KIND_OAUTH2",
						oauth2: { tokenUrl: "https://b.example.com/token", clientId: "c" },
					},
				},
				{ id: "c", provider: "DATASOURCE_PROVIDER_CRAWLER" },
			],
		});
		const client = createDatasourceClient({
			apiBase: "http://example.test",
			getAccessToken: () => "viewer",
		});
		const [bearer, refresh, crawler] = await client.listSources("org-1");
		expect(bearer.provider).toBe("api");
		expect(bearer.api).toEqual({
			baseUrl: "https://a.example.com",
			resourcePath: "",
			credentialKind: "bearer",
			oauth2Grant: undefined,
		});
		expect(refresh.api?.oauth2Grant).toBe("refresh_token");
		// Named as the catalog keys it, so the row can say which provider it is.
		expect(crawler.provider).toBe("crawler");
		expect(crawler.api).toBeUndefined();
	});

	it("declares operations with their schemas and effects", async () => {
		const { calls } = stubFetch({});
		const client = createDatasourceClient({
			apiBase: "http://example.test",
			getAccessToken: () => "viewer",
		});
		await client.declareSourceOperations!("org-1", "ds-api", [
			{
				name: "get_record",
				method: "GET",
				path: "/records/{id}",
				inputSchema: {
					type: "object",
					properties: { id: { type: "string" } },
					additionalProperties: false,
				},
				outputSchema: { type: "object" },
				effect: "read_only",
			},
			{
				name: "create_record",
				description: "Creates a record",
				method: "POST",
				path: "/records",
				query: ["dry_run"],
				inputSchema: { type: "object", additionalProperties: false },
				outputSchema: { type: "object" },
				effect: "mutation",
				maxOutputBytes: 4096,
			},
		]);
		expect(calls[0].url).toContain(
			"saas.accounts.v1.DatasourceService/DeclareSourceOperations",
		);
		expect(calls[0].body).toEqual({
			orgId: "org-1",
			sourceId: "ds-api",
			operations: [
				{
					name: "get_record",
					method: "GET",
					path: "/records/{id}",
					inputSchema: {
						type: "object",
						properties: { id: { type: "string" } },
						additionalProperties: false,
					},
					outputSchema: { type: "object" },
					effect: "EFFECT_READ_ONLY",
				},
				{
					name: "create_record",
					description: "Creates a record",
					method: "POST",
					path: "/records",
					query: ["dry_run"],
					inputSchema: { type: "object", additionalProperties: false },
					outputSchema: { type: "object" },
					effect: "EFFECT_MUTATION",
					maxOutputBytes: 4096,
				},
			],
		});
	});
});

// Removing a token is the reconnect that carries none and says so, and a
// source's credential mode arrives as the word the page uses.
it("removes a source's token through the reconnect, and reads how each source authenticates", async () => {
	const { calls } = stubFetchSequence([
		reply({ jobId: "job-3" }),
		reply({
			datasources: [
				{
					...oneSource.datasources[0],
					credentialMode: "DATASOURCE_CREDENTIAL_MODE_STATIC_SECRET",
				},
				{
					...oneSource.datasources[0],
					id: "ds-2",
					credentialMode: "DATASOURCE_CREDENTIAL_MODE_ORG_APP",
				},
				{
					...oneSource.datasources[0],
					id: "ds-3",
					credentialMode: "DATASOURCE_CREDENTIAL_MODE_NONE",
				},
				{ ...oneSource.datasources[0], id: "ds-4" },
			],
		}),
	]);
	const client = createDatasourceClient({
		apiBase: "http://example.test",
		getAccessToken: () => "viewer",
	});
	await expect(
		client.removeSourceCredential!("org-1", "source-1"),
	).resolves.toBe("job-3");
	expect(calls[0].url).toContain(
		"saas.accounts.v1.DatasourceService/SyncSource",
	);
	expect(calls[0].body).toEqual({
		orgId: "org-1",
		id: "source-1",
		reconnect: true,
		removeCredential: true,
	});
	const sources = await client.listSources("org-1");
	expect(sources.map((source) => source.credentialMode)).toEqual([
		"token",
		"app",
		"public",
		undefined,
	]);
});
