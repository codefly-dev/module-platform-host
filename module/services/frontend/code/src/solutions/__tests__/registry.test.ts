import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// registry.ts is server-only; the marker package throws when imported outside a
// server component, so neutralize it for the unit test.
vi.mock("server-only", () => ({}));

// The registry resolves the gateway endpoint and the cluster-internal secret
// through the Codefly SDK; vi.mock is hoisted above module init.
const { getEndpoints, getWorkspaceSecret } = vi.hoisted(() => ({
  getEndpoints: vi.fn<() => Array<Record<string, unknown>>>(() => []),
  getWorkspaceSecret:
    vi.fn<(name: string, key: string) => string | undefined>(),
}));
vi.mock("codefly", async () => ({
	...(await vi.importActual<typeof import("codefly")>("codefly")), getEndpoints, getWorkspaceSecret, networkInstance: () => { const endpoints = getEndpoints(); if (endpoints.length !== 1) throw new Error("gateway unavailable"); return endpoints[0]; } }));

import { groupSolutionNavigation } from "@/solutions/solution-groups";

import type {
  SolutionEntitlement,
  ViewerEntitlements,
} from "@/solutions/entitlements";
import {
  cachedProjection,
  entitledSolutions,
  invalidateProjections,
  navProjection,
  surfacesProjection,
} from "@/solutions/projections";
import {
  browserManifestUrl,
  detailProjection,
  findSolution,
  loadSolutions,
  parseManifest,
} from "@/solutions/registry";

// The host's target for a route alias, in these fixtures. A projection joins
// entitlements to manifests on the TARGET, so a fixture has to make the two
// agree the way the registry snapshot does — the manifest's target is stamped
// from the record, never parsed from the solution's own manifest.
const targetFor = (alias: string) => `target-${alias}`;

// The entitlement every projection now requires. A healthy one is the ordinary
// case: the org installed the solution and the viewer's team was granted it.
const granted: SolutionEntitlement = {
  targetId: targetFor("audit"),
  healthy: true,
  scopeNodeId: "11111111-1111-1111-1111-111111111111",
  installationId: "22222222-2222-2222-2222-222222222222",
};
const grantedButUnhealthy: SolutionEntitlement = { ...granted, healthy: false };

function baseManifest(overrides: Record<string, unknown> = {}) {
  return {
    id: "audit",
    nav: { title: "Audit", path: "/s/audit" },
    frontend: {
      type: "module-federation",
      manifestUrl: "https://audit.internal/mf-manifest.json",
      exposedModule: "./Page",
    },
    ...overrides,
  };
}

describe("parseManifest", () => {
  it("accepts a well-formed manifest and defaults serviceAlias to id", () => {
    const parsed = parseManifest(baseManifest());
    expect(parsed).not.toBeNull();
    expect(parsed?.backend.serviceAlias).toBe("audit");
    expect(parsed?.frontend.manifestUrl).toBe(
      "https://audit.internal/mf-manifest.json",
    );
  });

  it("preserves an explicit serviceAlias", () => {
    const parsed = parseManifest(
      baseManifest({ backend: { serviceAlias: "audit-svc" } }),
    );
    expect(parsed?.backend.serviceAlias).toBe("audit-svc");
  });

  it("rejects a nav path that is not a safe in-app path", () => {
    for (const path of [
      "https://evil.example/x", // absolute off-site
      "//evil.example", // protocol-relative
      "javascript:alert(1)", // scheme, no leading slash
      "relative/path", // not absolute
      "/x y", // whitespace
      "/x\\y", // backslash
    ]) {
      expect(
        parseManifest(baseManifest({ nav: { title: "X", path } })),
        `path ${JSON.stringify(path)} must be rejected`,
      ).toBeNull();
    }
  });

  it("rejects a manifest URL that is neither absolute http(s) nor a backend path", () => {
    for (const manifestUrl of [
      "relative/mf-manifest.json", // neither absolute nor root-relative
      "//evil.example/mf-manifest.json", // protocol-relative: another origin
      "/assets/../api/internal/solutions", // climbs out of the solution
      "/./assets/mf-manifest.json",
      "/assets/mf manifest.json", // whitespace
      "/assets\\mf-manifest.json", // backslash
      "javascript:alert(1)",
      "data:text/javascript,alert(1)",
      "file:///etc/passwd",
      "https://user:pass@audit.internal/mf.json", // embedded credentials
    ]) {
      const manifest = baseManifest();
      (manifest.frontend as Record<string, unknown>).manifestUrl = manifestUrl;
      expect(
        parseManifest(manifest),
        `manifestUrl ${JSON.stringify(manifestUrl)} must be rejected`,
      ).toBeNull();
    }
  });

  it("rejects structurally invalid payloads", () => {
    expect(parseManifest(null)).toBeNull();
    expect(parseManifest({})).toBeNull();
    expect(parseManifest(baseManifest({ id: "" }))).toBeNull();
    const noExposed = baseManifest();
    (noExposed.frontend as Record<string, unknown>).exposedModule = "";
    expect(parseManifest(noExposed)).toBeNull();
  });

  // The id is a slug everywhere it is used — it names the proxy base in a URL
  // path and it is echoed into a server log line — but it was the one slug
  // nothing checked, so any non-empty string got through.
  it("holds the id to the same slug rule every surface id answers to", () => {
    for (const id of [
      'x\nsolution registration: "audit" registered (revision 999, active)',
      "../../etc",
      "Audit",
      "has space",
      "-leading",
      "trailing-",
    ]) {
      expect(parseManifest(baseManifest({ id }))).toBeNull();
    }
    for (const id of ["audit", "a", "a-b_c9"]) {
      expect(parseManifest(baseManifest({ id }))?.id).toBe(id);
    }
  });
});

describe("parseManifest dashboard slot", () => {
  const validGraph = {
    events: [{ name: "login", type: "auth.login.v1" }],
    metrics: [
      {
        id: "logins",
        kind: "source",
        filter: { event: "login" },
        groupBy: "time",
        bucket: "day",
        aggregation: "count",
      },
    ],
    dashboards: [
      {
        id: "activity",
        layout: "grid",
        widgets: [{ id: "logins", metric: "logins", visualization: "line" }],
      },
    ],
  };

  it("omits the dashboard when the manifest declares none", () => {
    expect(parseManifest(baseManifest())?.dashboard).toBeUndefined();
  });

  it("carries a well-formed dashboard data graph through", () => {
    const parsed = parseManifest(baseManifest({ dashboard: validGraph }));
    expect(parsed?.dashboard?.dashboards[0]?.id).toBe("activity");
  });

  it("carries a dashboard grouped into sections through", () => {
    const sectioned = {
      ...validGraph,
      dashboards: [
        {
          ...validGraph.dashboards[0],
          sections: [
            { id: "overview", title: "Overview" },
            { id: "detail", title: "Detail", description: "Day by day." },
          ],
          widgets: [
            {
              id: "logins",
              metric: "logins",
              visualization: "line",
              section: "detail",
            },
          ],
        },
      ],
    };
    const parsed = parseManifest(baseManifest({ dashboard: sectioned }));
    expect(parsed?.dashboard?.dashboards[0]?.sections).toEqual(
      sectioned.dashboards[0].sections,
    );
    expect(parsed?.dashboard?.dashboards[0]?.widgets[0]?.section).toBe(
      "detail",
    );
  });

  it("rejects the registration when a widget names a section its dashboard does not declare", () => {
    const misplaced = {
      ...validGraph,
      dashboards: [
        {
          ...validGraph.dashboards[0],
          sections: [{ id: "overview", title: "Overview" }],
          widgets: [
            {
              id: "logins",
              metric: "logins",
              visualization: "line",
              section: "elsewhere",
            },
          ],
        },
      ],
    };
    expect(parseManifest(baseManifest({ dashboard: misplaced }))).toBeNull();
  });

  it("carries a metric's value format through", () => {
    const formatted = {
      ...validGraph,
      metrics: [{ ...validGraph.metrics[0], format: "percent" }],
    };
    const parsed = parseManifest(baseManifest({ dashboard: formatted }));
    expect(parsed?.dashboard?.metrics[0]?.format).toBe("percent");
  });

  it("rejects the registration when a metric names an unsupported format", () => {
    const misformatted = {
      ...validGraph,
      metrics: [{ ...validGraph.metrics[0], format: "currency" }],
    };
    expect(parseManifest(baseManifest({ dashboard: misformatted }))).toBeNull();
  });

  it("rejects the whole registration when the dashboard graph is malformed", () => {
    // A widget bound to a metric the graph never declares fails referential
    // integrity; the registration is refused rather than stored without it.
    const brokenGraph = {
      events: [],
      metrics: [],
      dashboards: [
        {
          id: "activity",
          layout: "grid",
          widgets: [{ id: "w", metric: "missing", visualization: "line" }],
        },
      ],
    };
    expect(parseManifest(baseManifest({ dashboard: brokenGraph }))).toBeNull();
  });
});

describe("parseManifest client surfaces", () => {
  function surface(overrides: Record<string, unknown> = {}) {
    return {
      id: "footnote",
      client: "word",
      title: "Footnote",
      module: "/surfaces/word/footnote.js",
      contract: 1,
      ...overrides,
    };
  }

  it("omits surfaces when the manifest declares none", () => {
    expect(parseManifest(baseManifest())?.surfaces).toBeUndefined();
  });

  it("adds no key to the stored bytes of a manifest that declares none", () => {
    // The registry recognises a re-registration as a lease renewal by byte
    // identity. A slot materialised as [] rather than left absent would move
    // every existing registrant's bytes, turning every heartbeat into a
    // content change and churning every replica's cache.
    const parsed = parseManifest(baseManifest());
    // Assert the parse SUCCEEDED first: JSON.stringify(null) is "null", which
    // contains no "surfaces" either, so a parser that rejected every manifest
    // would satisfy the absence check while proving nothing.
    expect(parsed).not.toBeNull();
    expect(JSON.stringify(parsed)).not.toContain("surfaces");
  });

  it("carries a well-formed declaration through whole", () => {
    const parsed = parseManifest(
      baseManifest({
        surfaces: [
          surface({
            description: "Cite a claim.",
            applies: { tagged: ["policy"] },
            events: ["documents.entry.*"],
          }),
        ],
      }),
    );
    expect(parsed?.surfaces).toEqual([
      {
        id: "footnote",
        client: "word",
        title: "Footnote",
        description: "Cite a claim.",
        module: "/surfaces/word/footnote.js",
        contract: 1,
        applies: { tagged: ["policy"] },
        events: ["documents.entry.*"],
      },
    ]);
  });

  it("copies the declared arrays out of the caller's payload", () => {
    // The parsed manifest is what lands in the process-wide snapshot. Holding
    // the caller's own arrays would let whoever still has the request body
    // change what every later reader sees.
    const tagged = ["policy"];
    const events = ["a.*"];
    const parsed = parseManifest(
      baseManifest({ surfaces: [surface({ applies: { tagged }, events })] }),
    );
    events.push("injected");
    tagged.push("injected");
    expect(parsed?.surfaces?.[0]?.events).toEqual(["a.*"]);
    expect(parsed?.surfaces?.[0]?.applies).toEqual({ tagged: ["policy"] });
  });

  it("does not constrain which client kinds exist", () => {
    // The set of kinds is deployment configuration. A host that enumerated them
    // would need a release before a new kind could be addressed at all.
    const parsed = parseManifest(
      baseManifest({
        surfaces: [surface({ client: "some-kind-the-host-never-heard-of" })],
      }),
    );
    expect(parsed?.surfaces?.[0]?.client).toBe(
      "some-kind-the-host-never-heard-of",
    );
  });

  it("rejects a module that is not a path on the solution's own origin", () => {
    for (const path of [
      "https://evil.example/surface.js",
      "//evil.example/surface.js",
      "javascript:alert(1)",
      "data:text/javascript,alert(1)",
      "surfaces/word/footnote.js",
      "/surfaces/word/foot note.js",
      "/surfaces\\word.js",
    ]) {
      expect(
        parseManifest(baseManifest({ surfaces: [surface({ module: path })] })),
        `module ${JSON.stringify(path)} must be rejected`,
      ).toBeNull();
    }
  });

  it("rejects a malformed surface rather than dropping it", () => {
    // Dropping one would leave the solution registered and looking like it
    // offers nothing, which is indistinguishable from offering nothing.
    for (const broken of [
      surface({ id: "" }),
      surface({ id: "Foot Note" }),
      surface({ client: "" }),
      surface({ client: "Word" }),
      surface({ title: "" }),
      surface({ contract: 0 }),
      surface({ contract: "1" }),
      surface({ description: 7 }),
      surface({ applies: "sometimes" }),
      surface({ applies: { tagged: ["ok", 3] } }),
      surface({ events: "documents.entry.*" }),
      surface({ events: [""] }),
    ]) {
      expect(
        parseManifest(baseManifest({ surfaces: [broken] })),
        `${JSON.stringify(broken)} must be rejected`,
      ).toBeNull();
    }
    expect(parseManifest(baseManifest({ surfaces: {} }))).toBeNull();
    expect(parseManifest(baseManifest({ surfaces: [null] }))).toBeNull();
  });

  it("rejects two surfaces of one kind sharing an id", () => {
    // A client sees one kind, so it keys on (solution id, surface id); the
    // stored record is deduplicated per (client, id) to match. A duplicate
    // makes that key ambiguous, and which one wins would be an accident of
    // ordering — while the same id under a different kind is a distinct
    // surface no single client ever sees twice.
    expect(
      parseManifest(baseManifest({ surfaces: [surface(), surface()] })),
    ).toBeNull();
    expect(
      parseManifest(
        baseManifest({
          surfaces: [surface(), surface({ client: "slack" })],
        }),
      ),
    ).not.toBeNull();
  });
});

describe("parseManifest declared sources", () => {
  function source(overrides: Record<string, unknown> = {}) {
    return {
      provider: "github",
      repo: "example-org/handbook",
      paths: ["proposals/"],
      ref: "main",
      label: "Proposals",
      ...overrides,
    };
  }

  it("keeps a well-formed declaration", () => {
    const parsed = parseManifest(baseManifest({ sources: [source()] }));
    expect(parsed?.sources).toEqual([
      {
        provider: "github",
        repo: "example-org/handbook",
        paths: ["proposals/"],
        ref: "main",
        label: "Proposals",
      },
    ]);
  });

  it("keeps a declaration that names only a repository", () => {
    const parsed = parseManifest(
      baseManifest({
        sources: [{ provider: "github", repo: "example-org/handbook" }],
      }),
    );
    expect(parsed?.sources).toEqual([
      { provider: "github", repo: "example-org/handbook" },
    ]);
  });

  it("adds no key to the stored bytes of a manifest that declares none", () => {
    // Same reason as the surfaces slot: the registry recognises a
    // re-registration as a lease renewal by byte identity, so a slot
    // materialised as [] would turn every heartbeat into a content change.
    const parsed = parseManifest(baseManifest());
    expect(parsed).not.toBeNull();
    expect(JSON.stringify(parsed)).not.toContain("sources");
  });

  it("refuses a repository the connect RPC would refuse", () => {
    // The pattern is AddGitHubSourceRequest.repo's. Refusing it at
    // registration is the whole value of declaring it: otherwise the error
    // arrives weeks later, when somebody presses Connect, and names a field
    // they cannot see.
    for (const repo of [
      "example-org",
      "example-org/handbook/extra",
      "example org/handbook",
      "https://github.com/example-org/handbook",
      "",
    ]) {
      expect(
        parseManifest(baseManifest({ sources: [source({ repo })] })),
        repo,
      ).toBeNull();
    }
  });

  it("refuses a malformed declaration whole rather than dropping it", () => {
    // A solution that meant to declare the repository it is built on should
    // learn its declaration is invalid, not silently lose it and show its
    // users a card asking them to pick a repository.
    const broken: Array<Record<string, unknown>> = [
      { provider: "gitlab", repo: "example-org/handbook" },
      source({ paths: "proposals/" }),
      source({ paths: [""] }),
      source({ paths: Array.from({ length: 65 }, (_, i) => `p${i}/`) }),
      source({ paths: ["x".repeat(513)] }),
      source({ ref: "" }),
      source({ ref: "x".repeat(256) }),
      source({ label: 7 }),
      // Blank, not merely empty. A ref of " " clears the connect RPC's bounds
      // (its branch has a maximum and no minimum), so accepting it here would
      // move the failure to GitHub, against a branch of that name — which is
      // the failure this validation exists to prevent. Same for a label that
      // would silently fall back to the repository, and a path prefix that
      // matches nothing.
      source({ ref: " " }),
      source({ label: "   " }),
      source({ paths: ["proposals/", "  "] }),
    ];
    for (const entry of broken) {
      expect(
        parseManifest(baseManifest({ sources: [entry] })),
        JSON.stringify(entry),
      ).toBeNull();
    }
    expect(parseManifest(baseManifest({ sources: "proposals" }))).toBeNull();
  });

  it("refuses a manifest that declares one repository twice", () => {
    // Nothing downstream could say which of the two a card renders, and the
    // contradiction is the manifest's own — so it is refused here rather than
    // reported to a reader who cannot fix it.
    expect(
      parseManifest(
        baseManifest({
          sources: [source(), source({ repo: "Example-Org/Handbook" })],
        }),
      ),
    ).toBeNull();
  });

  it("keeps the declaration off the internal detail projection", () => {
    // Like the dashboard graph: the solution page reads it in process and
    // hands it to the remote it mounts, so no HTTP reader spends the bytes.
    const parsed = parseManifest(baseManifest({ sources: [source()] }));
    expect(parsed).not.toBeNull();
    expect(JSON.stringify(detailProjection(parsed!))).not.toContain(
      "handbook",
    );
  });
});

describe("browserManifestUrl", () => {
  function withManifestUrl(manifestUrl: string) {
    const manifest = baseManifest();
    (manifest.frontend as Record<string, unknown>).manifestUrl = manifestUrl;
    const parsed = parseManifest(manifest);
    if (parsed === null) throw new Error(`${manifestUrl} must parse`);
    return parsed;
  }

  it("serves a backend-relative manifest through this host's own origin", () => {
    // A pod cannot know an address the browser reaches; its backend path it
    // does know, and the host serves that same-origin through the proxy.
    expect(browserManifestUrl(withManifestUrl("/assets/mf-manifest.json"))).toBe(
      "/api/solutions/audit/proxy/assets/mf-manifest.json",
    );
  });

	it("gives an applied generation its own asset directory for the complete relative federation graph", () => {
		const version = "a".repeat(64);
		const manifest = {
			...withManifestUrl("/assets/mf-manifest.json"),
			assetVersion: version,
		};
		const url = browserManifestUrl(manifest);
		expect(url).toBe(
			`/api/solutions/audit/versions/${version}/proxy/assets/mf-manifest.json`,
		);
		const entry = new URL("remoteEntry.js", `https://host.example${url}`);
		expect(entry.pathname).toBe(
			`/api/solutions/audit/versions/${version}/proxy/assets/remoteEntry.js`,
		);
		expect(new URL("chunks/page.hash.js", entry).pathname).toBe(
			`/api/solutions/audit/versions/${version}/proxy/assets/chunks/page.hash.js`,
		);
		expect(
			parseManifest(baseManifest({ assetVersion: version }))?.assetVersion,
		).toBeUndefined();
	});

  it("takes the host-served form as registered", () => {
    expect(
      browserManifestUrl(
        withManifestUrl("/api/solutions/audit/proxy/assets/mf-manifest.json"),
      ),
    ).toBe("/api/solutions/audit/proxy/assets/mf-manifest.json");
  });

  it("does not let one solution's path borrow another's proxy base", () => {
    expect(
      browserManifestUrl(
        withManifestUrl("/api/solutions/other/proxy/assets/mf-manifest.json"),
      ),
    ).toBe(
      "/api/solutions/audit/proxy/api/solutions/other/proxy/assets/mf-manifest.json",
    );
  });

  it("loads an absolute manifest from where it was registered", () => {
    expect(
      browserManifestUrl(withManifestUrl("https://cdn.example/mf-manifest.json")),
    ).toBe("https://cdn.example/mf-manifest.json");
  });
});

describe("surfacesProjection", () => {
  function withSurfaces(surfaces: unknown[]) {
    const parsed = parseManifest(baseManifest({ surfaces }));
    if (parsed === null) throw new Error("fixture manifest must parse");
    return parsed;
  }

  const manifest = withSurfaces([
    {
      id: "footnote",
      client: "word",
      title: "Footnote",
      module: "/surfaces/word/footnote.js",
      contract: 1,
    },
    {
      id: "ask",
      client: "slack",
      title: "Ask",
      module: "/surfaces/slack/ask.js",
      contract: 2,
    },
  ]);

  it("projects only the asked-for kind, named by the solution", () => {
    expect(surfacesProjection(manifest, "word", granted)).toEqual({
      id: "audit",
      title: "Audit",
      // Without this the declared module path resolves against nothing.
      origin: "https://audit.internal",
      available: true,
      surfaces: [
        {
          id: "footnote",
          client: "word",
          title: "Footnote",
          description: undefined,
          module: "/surfaces/word/footnote.js",
          contract: 1,
          applies: undefined,
          events: undefined,
        },
      ],
    });
  });

  it("carries the origin without the manifest path it came from", () => {
    const projected = surfacesProjection(manifest, "word", granted);
    expect(projected?.origin).toBe("https://audit.internal");
    expect(JSON.stringify(projected)).not.toContain("mf-manifest.json");
  });

  it("reports nothing for a kind the solution does not serve", () => {
    expect(surfacesProjection(manifest, "excel", granted)).toBeNull();
    expect(surfacesProjection(withSurfaces([]), "word", granted)).toBeNull();
  });

  it("does not hand out a reference into the cached snapshot", () => {
    // The snapshot outlives the response and is read by every later caller,
    // including other client kinds reading the same manifest objects. A
    // shallow copy protects the top-level strings and silently shares the two
    // fields that are not strings, so this mutates those.
    const cached = withSurfaces([
      {
        id: "footnote",
        client: "word",
        title: "Footnote",
        module: "/surfaces/word/footnote.js",
        contract: 1,
        applies: { tagged: ["policy"] },
        events: ["documents.entry.*"],
      },
    ]);
    const surface = surfacesProjection(cached, "word", granted)?.surfaces[0];
    if (surface === undefined) throw new Error("expected one surface");
    surface.title = "Rewritten";
    surface.events?.push("injected");
    if (typeof surface.applies === "object") {
      surface.applies.tagged.push("injected");
    }
    expect(cached.surfaces?.[0]?.title).toBe("Footnote");
    expect(cached.surfaces?.[0]?.events).toEqual(["documents.entry.*"]);
    expect(cached.surfaces?.[0]?.applies).toEqual({ tagged: ["policy"] });
  });
});
// The registry is no longer a map in this process: it is a cached projection of
// the durable record, read through the gateway. These cover what that shift put
// at risk — an outage must degrade rather than empty the navigation, and a
// half-registered solution must never reach the nav.
describe("registry snapshot", () => {
  const GATEWAY = "http://gateway.internal:8080";

  function manifestFor(id: string, order: number) {
    return JSON.stringify({
      id,
      nav: { title: id.toUpperCase(), path: `/s/${id}`, order },
      frontend: {
        type: "module-federation",
        manifestUrl: `https://${id}.internal/mf-manifest.json`,
        exposedModule: "./Page",
      },
      backend: { serviceAlias: id },
    });
  }

  function snapshotResponse(
    solutions: Array<{ id: string; status: string; manifest?: string; kind?: string; targetId?: string }>,
  ) {
    return new Response(
      JSON.stringify({ revision: 7, solutions }),
      {
        status: 200,
        headers: { "content-type": "application/json" },
      },
    );
  }

  beforeEach(() => {
    const g = globalThis as Record<string, unknown>;
    g.__solutionSnapshot = null;
    g.__solutionSnapshotInFlight = null;
    g.__solutionSnapshotFailure = null;
    getEndpoints.mockReturnValue([
      { service: "auth-gateway", name: "rest", address: `${GATEWAY}/rest` },
    ]);
    getWorkspaceSecret.mockReturnValue("internal-test-token");
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    getEndpoints.mockReset();
    getWorkspaceSecret.mockReset();
  });

  it("resolves an active headless solution for MCP without publishing a page", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => snapshotResponse([
      { id: "notes", status: "active", kind: "solution" },
      { id: "module", status: "active", kind: "module" },
      { id: "removed", status: "retired", kind: "solution" },
    ])));
    expect(await findSolution("notes")).toBeNull();
    expect(await findSolution("notes", true)).toEqual({ backend: { serviceAlias: "notes" } });
    expect(await findSolution("module", true)).toBeNull();
    expect(await findSolution("removed", true)).toBeNull();
  });

  it("loads either kind and trusts only the host declaration for routing and consent", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => snapshotResponse([
      {id: "audit", kind: "module", targetId: targetFor("audit"), status: "active", manifest: JSON.stringify(baseManifest({kind: "solution"}))},
      {id: "reports", kind: "solution", status: "active", manifest: manifestFor("reports", 2)},
    ])));
    const manifests = await loadSolutions();
    if (manifests === "unavailable") throw new Error("fixture registry must load");
    expect(manifests?.find(m => m.id === "audit")?.kind).toBe("module");
    expect(manifests?.find(m => m.id === "reports")?.kind).toBe("solution");
    const sharedModule = manifests!.find(m => m.id === "audit")!;
    expect(navProjection(sharedModule, granted)?.id).toBe("audit");
    expect(entitledSolutions([sharedModule], entitlements({solutions: [{...granted, targetId: "another-target"}]}))).toEqual([]);
    expect(parseManifest(baseManifest({kind: "module"}))?.kind).toBeUndefined();
  });

  it("checks runtime compatibility on the read-only projection", async () => {
    const manifest = baseManifest({ schemaVersion: 999 });
    vi.stubGlobal("fetch", vi.fn(async () => snapshotResponse([
      { id: "audit", status: "active", manifest: JSON.stringify(manifest) },
    ])));
    expect(await loadSolutions()).toEqual([]);
    expect(await findSolution("audit")).toBeNull();
  });

  // Every browser polling the navigation drives this read, so a registry
  // outage printed a line per read for as long as it lasted — and the
  // registration endpoint's own per-request line is switched off for that path
  // in next.config.mjs, which leaves this the only thing saying the registry is
  // unreachable. It has to stay readable, and it has to say when it ends.
  it("reports an unreadable registry as one condition, and its recovery", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const info = vi.spyOn(console, "info").mockImplementation(() => {});
    const g = globalThis as Record<string, unknown>;
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("down", { status: 503 })),
    );
    for (let read = 0; read < 9; read++) {
      g.__solutionSnapshot = null;
      g.__solutionSnapshotInFlight = null;
      expect(await loadSolutions()).toBe("unavailable");
    }
    expect(error).toHaveBeenCalledTimes(1);
    expect(String(error.mock.calls[0]?.[0])).toContain("gateway answered 503");

    // Still failing at a milestone says so again; silence while it is still
    // broken is the other way this goes wrong.
    g.__solutionSnapshot = null;
    g.__solutionSnapshotInFlight = null;
    expect(await loadSolutions()).toBe("unavailable");
    expect(error).toHaveBeenCalledTimes(2);
    expect(String(error.mock.calls[1]?.[0])).toContain("after 10 reads");

    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        snapshotResponse([
          { id: "a", status: "active", manifest: manifestFor("a", 1) },
        ]),
      ),
    );
    g.__solutionSnapshot = null;
    g.__solutionSnapshotInFlight = null;
    expect(await loadSolutions()).not.toBe("unavailable");
    expect(String(info.mock.calls[0]?.[0])).toContain(
      "snapshot readable again after 10 failed reads",
    );
    error.mockRestore();
    info.mockRestore();
  });

  it("serves active registrations ordered for the navigation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        snapshotResponse([
          { id: "a", status: "active", manifest: manifestFor("a", 2) },
          { id: "b", status: "active", manifest: manifestFor("b", 1) },
        ]),
      ),
    );
    const solutions = await loadSolutions();
    expect(solutions).not.toBe("unavailable");
    expect((solutions as Array<{ id: string }>).map((s) => s.id)).toEqual([
      "b",
      "a",
    ]);
    expect(await findSolution("a")).toMatchObject({ nav: { title: "A" } });
  });

  // A solution that registered its page but not its backend is durable and
  // visible to an operator, and deliberately absent from the navigation.
  it("hides a registration that is not active", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        snapshotResponse([
          {
            id: "pending",
            status: "pending",
            manifest: manifestFor("pending", 1),
          },
          { id: "gone", status: "tombstoned" },
        ]),
      ),
    );
    expect(await loadSolutions()).toEqual([]);
    expect(await findSolution("pending")).toBeNull();
  });

  it("reports unavailable rather than empty when the gateway cannot be reached", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("unreachable");
      }),
    );
    expect(await loadSolutions()).toBe("unavailable");
    expect(await findSolution("a")).toBe("unavailable");
  });

  it("fails closed when no internal credential is configured", async () => {
    getWorkspaceSecret.mockReturnValue(undefined);
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    expect(await loadSolutions()).toBe("unavailable");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("drops an expired snapshot when a refetch fails", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(snapshotResponse([
        { id: "a", status: "active", manifest: manifestFor("a", 1) },
      ]))
      .mockRejectedValue(new Error("unreachable")));
    expect(await loadSolutions()).toHaveLength(1);
    const state = globalThis as Record<string, unknown>;
    state.__solutionSnapshot = { ...(state.__solutionSnapshot as object), expiresAt: 0 };
    expect(await loadSolutions()).toBe("unavailable");
    expect(await findSolution("a")).toBe("unavailable");
    expect(state.__solutionSnapshot).toBeNull();
  });

  // Unbounded, a wedged gateway never settles the fetch. Readers coalesce onto
  // that promise and `__solutionSnapshotInFlight` is only cleared in .finally,
  // so one half-open connection stalls every later read in the process.
  it("bounds every registry request so a wedged gateway cannot stall the process", async () => {
    const seen: Array<RequestInit | undefined> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        seen.push(init);
        return snapshotResponse([
          { id: "a", status: "active", manifest: manifestFor("a", 1) },
        ]);
      }),
    );

    await loadSolutions();
    expect(seen).toHaveLength(1);
    for (const init of seen) {
      expect(
        init?.signal,
        "every registry request must carry an abort signal",
      ).toBeInstanceOf(AbortSignal);
    }
  });

  it("drops a stored manifest that no longer validates", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        snapshotResponse([
          {
            id: "bad",
            status: "active",
            manifest: JSON.stringify({ id: "bad" }),
          },
        ]),
      ),
    );
    expect(await loadSolutions()).toEqual([]);
  });


});

describe("surfacesProjection for a solution served through the host", () => {
  const manifest = (() => {
    const candidate = baseManifest({
      surfaces: [
        {
          id: "footnote",
          client: "word",
          title: "Footnote",
          module: "/assets/surfaces/footnote.js",
          contract: 1,
        },
      ],
    });
    (candidate.frontend as Record<string, unknown>).manifestUrl =
      "/assets/mf-manifest.json";
    const parsed = parseManifest(candidate);
    if (parsed === null) throw new Error("fixture manifest must parse");
    return parsed;
  })();

  it("resolves modules against this host's origin, under the solution's proxy", () => {
    expect(surfacesProjection(manifest, "word", granted, "https://app.example")).toMatchObject({
      origin: "https://app.example",
      surfaces: [{ module: "/api/solutions/audit/proxy/assets/surfaces/footnote.js" }],
    });
  });

  it("leaves the solution out when there is no host origin to resolve against", () => {
    expect(surfacesProjection(manifest, "word", granted)).toBeNull();
  });

	it.each(["module", "solution"] as const)(
		"keeps a %s client surface and its relative imports in the page's asset generation",
		(kind) => {
			const origin = "https://app.example";
			const project = (version: string) => {
				const selected = { ...manifest, kind, assetVersion: version };
				const surface = surfacesProjection(selected, "word", granted, origin);
				const entry = new URL(surface!.surfaces[0].module, surface!.origin);
				const base = `/api/solutions/audit/versions/${version}/proxy/assets/`;
				expect(entry.pathname).toBe(`${base}surfaces/footnote.js`);
				expect(new URL("chunks/deferred.js", entry).pathname).toBe(
					`${base}surfaces/chunks/deferred.js`,
				);
				expect(browserManifestUrl(selected)).toBe(`${base}mf-manifest.json`);
				return entry.href;
			};
			expect(project("a".repeat(64))).not.toBe(project("b".repeat(64)));
			expect(manifest.surfaces![0].module).toBe("/assets/surfaces/footnote.js");
		},
	);
});

// ---------------------------------------------------------------------------
// Per-organization, per-viewer narrowing (issue #949)
// ---------------------------------------------------------------------------

function entitlements(
  overrides: Partial<ViewerEntitlements> & {
    solutions?: SolutionEntitlement[];
  } = {},
): ViewerEntitlements {
  const { solutions = [granted], ...rest } = overrides;
  return {
    org: "org-acme",
    viewer: "viewer-1",
    byTarget: new Map(
      solutions.map((entitlement) => [entitlement.targetId, entitlement]),
    ),
    revision: solutions.map((s) => `${s.targetId}:${s.healthy}`).join("|"),
    ...rest,
  };
}

function manifestFor(id: string) {
  const parsed = parseManifest(
    baseManifest({ id, nav: { title: id, path: `/s/${id}` } }),
  );
  if (parsed === null) throw new Error("fixture manifest must parse");
  // Stamped exactly as manifestsFromSnapshot stamps it: the target is the
  // host's fact about the record, not a field of the document.
  return { ...parsed, targetId: targetFor(id) };
}

describe("entitledSolutions", () => {
  it("leaves out a deployed solution the organization has not installed", () => {
    // The whole point of the narrowing: registered is not the same as usable.
    const registered = [manifestFor("audit"), manifestFor("ledger")];
    const pairs = entitledSolutions(registered, entitlements());
    expect(pairs.map(({ manifest }) => manifest.id)).toEqual(["audit"]);
  });

  it("gives two teams in one organization genuinely different sets", () => {
    const registered = [
      manifestFor("audit"),
      manifestFor("ledger"),
      manifestFor("intake"),
    ];
    // Same org, same registered set, different grants — which is the acceptance
    // case: the answer must be a function of the viewer, not of the deployment.
    const reviewers = entitlements({
      viewer: "viewer-in-reviewers",
      solutions: [granted],
    });
    const clerks = entitlements({
      viewer: "viewer-in-clerks",
      solutions: [
        { targetId: targetFor("ledger"), healthy: true, scopeNodeId: "node-ledger", installationId: "" },
        { targetId: targetFor("intake"), healthy: true, scopeNodeId: "node-intake", installationId: "" },
      ],
    });
    expect(
      entitledSolutions(registered, reviewers).map(({ manifest }) => manifest.id),
    ).toEqual(["audit"]);
    expect(
      entitledSolutions(registered, clerks).map(({ manifest }) => manifest.id),
    ).toEqual(["ledger", "intake"]);
  });

  it("narrows after a revocation", () => {
    const registered = [manifestFor("audit"), manifestFor("ledger")];
    const before = entitlements({
      solutions: [
        granted,
        { targetId: targetFor("ledger"), healthy: true, scopeNodeId: "node-ledger", installationId: "" },
      ],
    });
    expect(entitledSolutions(registered, before)).toHaveLength(2);
    // The grant on `ledger` is revoked: the authority stops returning it, so the
    // projection stops carrying it. Nothing about the registration changed.
    const after = entitlements({ solutions: [granted] });
    expect(
      entitledSolutions(registered, after).map(({ manifest }) => manifest.id),
    ).toEqual(["audit"]);
  });

  it("ignores an entitlement for a solution this deployment does not serve", () => {
    // An org can hold an installation for a solution that was deregistered or
    // has not registered yet. That is not an error to report into a menu.
    const pairs = entitledSolutions(
      [manifestFor("audit")],
      entitlements({
        solutions: [
          granted,
          { targetId: targetFor("retired"), healthy: true, scopeNodeId: "node-retired", installationId: "" },
        ],
      }),
    );
    expect(pairs.map(({ manifest }) => manifest.id)).toEqual(["audit"]);
  });
});

describe("projection availability", () => {
  it("keeps an unhealthy installation visible and marks it unavailable", () => {
    // Visible, because the org installed it and the viewer was granted it —
    // hiding it sends someone looking for a grant that already exists. Not
    // available, because it must not be routed as though it were serving.
    expect(navProjection(manifestFor("audit"), grantedButUnhealthy)).toEqual({
      id: "audit",
      kind: "solution",
      nav: { title: "audit", path: "/s/audit" },
      available: false,
    });
  });

  it("marks a healthy installation available", () => {
    expect(navProjection(manifestFor("audit"), granted).available).toBe(true);
  });
});

describe("cachedProjection", () => {
  beforeEach(() => {
    invalidateProjections();
  });

  it("recomputes when the authority revision moves", () => {
    const compute = vi.fn(() => ["audit"]);
    const before = entitlements();
    expect(cachedProjection(before, "word", 1, compute)).toEqual(["audit"]);
    // Same key: reused.
    cachedProjection(before, "word", 1, compute);
    expect(compute).toHaveBeenCalledTimes(1);
    // A revoke moves the revision, so the key moves and the menu is recomputed.
    // Without this a cached projection outlives the grant that justified it —
    // the one failure this cache key exists to prevent.
    cachedProjection(entitlements({ solutions: [] }), "word", 1, compute);
    expect(compute).toHaveBeenCalledTimes(2);
  });

  it("does not share a projection between organizations, viewers or kinds", () => {
    const compute = vi.fn(() => ["audit"]);
    const base = entitlements();
    cachedProjection(base, "word", 1, compute);
    cachedProjection({ ...base, org: "org-other" }, "word", 1, compute);
    cachedProjection({ ...base, viewer: "viewer-2" }, "word", 1, compute);
    cachedProjection(base, "excel", 1, compute);
    // Four distinct keys — one per dimension the projection depends on.
    expect(compute).toHaveBeenCalledTimes(4);
  });

  it("recomputes when the registered set moves under an unchanged grant", () => {
    const compute = vi.fn(() => ["audit"]);
    const base = entitlements();
    cachedProjection(base, "word", 1, compute);
    // A re-registration with a new nav title moves no grant, so the authority
    // revision is identical; the registry revision is what must catch it.
    cachedProjection(base, "word", 2, compute);
    expect(compute).toHaveBeenCalledTimes(2);
  });
});

describe("an entitlement that can never join a registration", () => {
  beforeEach(() => {
    (globalThis as Record<string, unknown>).__unjoinableSolutionIdentifiers =
      undefined;
  });

  it("is reported once when a viewer is entitled to a target the registry does not serve", () => {
    // Ordinary during a redeploy, so it is debug volume rather than an error —
    // but reported ONCE per target, because a lasting mismatch means presence
    // and installation have genuinely diverged and nothing else would say so.
    const logged = vi.spyOn(console, "debug").mockImplementation(() => {});
    try {
      const unserved = entitlements({
        solutions: [
          granted,
          {
            targetId: "target-not-currently-served",
            healthy: true,
            scopeNodeId: "node-x",
            installationId: "",
          },
        ],
      });
      entitledSolutions([manifestFor("audit")], unserved);
      entitledSolutions([manifestFor("audit")], unserved);
      const reports = logged.mock.calls.filter((call) =>
        String(call[0]).includes("target-not-currently-served"),
      );
      expect(reports).toHaveLength(1);
    } finally {
      logged.mockRestore();
    }
  });

  it("does not report a slug-shaped id this deployment simply does not serve", () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      entitledSolutions(
        [manifestFor("audit")],
        entitlements({
          solutions: [
            granted,
            { targetId: targetFor("retired"), healthy: true, scopeNodeId: "node-retired", installationId: "" },
          ],
        }),
      );
      expect(errors).not.toHaveBeenCalled();
    } finally {
      errors.mockRestore();
    }
  });
});


describe("solution grouping does not confer access", () => {
  const group = { id: "operations", title: "Operations", order: 1 };
  it("filters individual targets before grouping, including a newly delivered sibling", () => {
    const registered = ["audit", "ledger", "new-sibling"].map((id) => ({
      ...manifestFor(id), kind: "solution" as const, group,
    }));
    const visible = entitledSolutions(registered, entitlements()).map(
      ({ manifest, entitlement }) => navProjection(manifest, entitlement),
    );
    expect(groupSolutionNavigation(visible).map((section) => section.items.map((item) => item.id))).toEqual([["audit"]]);
    expect(groupSolutionNavigation(entitledSolutions(registered, entitlements({ solutions: [] })).map(
      ({ manifest, entitlement }) => navProjection(manifest, entitlement),
    ))).toEqual([]);
  });
  it("regrouping changes presentation without changing grant inputs or target identity", () => {
    const permissions = entitlements();
    const revision = permissions.revision;
    const solution = { ...manifestFor("audit"), kind: "solution" as const, group };
    const moved = { ...solution, group: { id: "review", title: "Review", order: 3 } };
    for (const candidate of [solution, moved]) {
      const [pair] = entitledSolutions([candidate], permissions);
      expect(pair.entitlement).toBe(granted);
      expect(pair.manifest.targetId).toBe(targetFor("audit"));
      expect(navProjection(pair.manifest, pair.entitlement).nav.path).toBe("/s/audit");
    }
    expect(permissions.revision).toBe(revision);
    expect(navProjection(moved, granted).group).toEqual(moved.group);
    expect(navProjection({ ...moved, kind: "module" }, granted).group).toBeUndefined();
  });
  it("rejects malformed group metadata when reading a manifest", () => {
    expect(parseManifest(baseManifest({ group }))?.group).toEqual(group);
    expect(parseManifest(baseManifest({ group: { ...group, grants: ["all"] } }))).toBeNull();
  });
});
