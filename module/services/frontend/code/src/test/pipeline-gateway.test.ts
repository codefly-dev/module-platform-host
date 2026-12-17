import type { ServiceEndpoint } from "codefly";
import { describe, expect, it } from "vitest";

import type { CodeflyRuntimeReader } from "@/lib/codefly-gateway-context";
import {
	codeflyInjectedRuntime,
	type PipelineRuntimeReader,
	productGatewayURL,
	productOrigin,
	runtimeWithResolvedOrigin,
} from "@/test/pipeline-gateway";

const ORIGIN = "http://localhost:21931";
const GATEWAY = "http://localhost:42152";

function frontendHTTP(
	overrides: Partial<ServiceEndpoint> = {},
): ServiceEndpoint {
	return {
		module: "host",
		service: "frontend",
		name: "http",
		protocol: "HTTP",
		address: ORIGIN,
		routes: [],
		...overrides,
	};
}

function authGatewayREST(
	overrides: Partial<ServiceEndpoint> = {},
): ServiceEndpoint {
	return frontendHTTP({
		service: "auth-gateway",
		name: "rest",
		protocol: "REST",
		address: GATEWAY,
		...overrides,
	});
}

function runtime(
	overrides: Partial<PipelineRuntimeReader> = {},
): PipelineRuntimeReader {
	return {
		currentModule: () => "host",
		currentService: () => "frontend",
		endpoints: () => [],
		resolveAddress: () => null,
		...overrides,
	};
}

/** A harness that started the graph itself: Codefly owns no execution context. */
function selfStartedRuntime(
	overrides: Partial<PipelineRuntimeReader> = {},
): PipelineRuntimeReader {
	return runtime({
		currentModule: () => "",
		currentService: () => "",
		...overrides,
	});
}

// The gateway-context reader a `runtimeWithResolvedOrigin` case passes through. It
// carries the two members the public origin now depends on — the configured value
// and whether this is a deployed build — because the origin is operator
// configuration and no longer derivable from a request.
function gatewayRuntime(
	overrides: Partial<CodeflyRuntimeReader> = {},
): CodeflyRuntimeReader {
	return {
		currentModule: () => "host",
		currentService: () => "frontend",
		endpoints: () => [authGatewayREST()],
		workspaceSecret: () => "internal-test-token",
		workspaceConfiguration: () => undefined,
		isDeployedBuild: () => false,
		...overrides,
	};
}

describe("codeflyInjectedRuntime", () => {
	it("recognizes a Codefly-owned test before endpoints are injected", () => {
		expect(codeflyInjectedRuntime(runtime({ endpoints: () => [] }))).toBe(true);
	});

	it("leaves a plain Vitest process responsible for starting dependencies", () => {
		expect(
			codeflyInjectedRuntime(
				runtime({ currentModule: () => "", currentService: () => "" }),
			),
		).toBe(false);
	});
});

describe("runtimeWithResolvedOrigin", () => {
	it("supplies the SDK-resolved own origin when Codefly runs only dependencies", () => {
		const adapted = runtimeWithResolvedOrigin(ORIGIN, gatewayRuntime());

		expect(adapted.endpoints()).toContainEqual(frontendHTTP());
	});

	it("does not replace an injected own endpoint", () => {
		const injected = frontendHTTP({ address: "https://app.cell.example" });
		const adapted = runtimeWithResolvedOrigin(
			ORIGIN,
			gatewayRuntime({
				endpoints: () => [injected],
			}),
		);

		expect(adapted.endpoints()).toEqual([injected]);
	});
});

describe("productOrigin", () => {
	it("returns the frontend's own injected HTTP origin", () => {
		expect(productOrigin(runtime({ endpoints: () => [frontendHTTP()] }))).toBe(
			ORIGIN,
		);
	});

	it("fails closed when Codefly injects more than one frontend/http endpoint", () => {
		// Two candidates means this is not the frontend's own graph. Even with a
		// resolvable fallback available, silently picking one would address the
		// wrong service — so it must throw rather than guess. This is the guard
		// productGatewayURL already had and productOrigin was missing.
		const ambiguous = runtime({
			endpoints: () => [
				frontendHTTP({ address: ORIGIN }),
				frontendHTTP({ address: "http://localhost:30000" }),
			],
			resolveAddress: () => "http://localhost:9999",
		});
		expect(() => productOrigin(ambiguous)).toThrow(
			/multiple frontend\/http endpoints/i,
		);
	});

	it("ignores endpoints from other services when selecting the origin", () => {
		const withNoise = runtime({
			endpoints: () => [
				authGatewayREST(),
				frontendHTTP({
					service: "marketing",
					address: "http://localhost:38311",
				}),
				frontendHTTP(),
			],
		});
		expect(productOrigin(withNoise)).toBe(ORIGIN);
	});

	it("falls back to SDK resolution when the harness started the graph itself", () => {
		expect(
			productOrigin(
				selfStartedRuntime({
					endpoints: () => [],
					resolveAddress: () => ORIGIN,
				}),
			),
		).toBe(ORIGIN);
	});

	it("throws when the origin can be neither injected nor resolved", () => {
		expect(() => productOrigin(selfStartedRuntime())).toThrow(
			/did not resolve frontend\/http/i,
		);
	});
});

describe("productGatewayURL", () => {
	it("returns the single injected auth-gateway/rest address", () => {
		expect(
			productGatewayURL(runtime({ endpoints: () => [authGatewayREST()] })),
		).toBe(GATEWAY);
	});

	it("fails closed when Codefly injects more than one auth-gateway/rest endpoint", () => {
		const ambiguous = runtime({
			endpoints: () => [
				authGatewayREST({ address: GATEWAY }),
				authGatewayREST({ address: "http://localhost:30001" }),
			],
			resolveAddress: () => "http://localhost:9999",
		});
		expect(() => productGatewayURL(ambiguous)).toThrow(
			/multiple auth-gateway\/rest endpoints/i,
		);
	});

	it("falls back to SDK resolution when the harness started the graph itself", () => {
		expect(
			productGatewayURL(
				selfStartedRuntime({
					endpoints: () => [],
					resolveAddress: () => GATEWAY,
				}),
			),
		).toBe(GATEWAY);
	});

	it("falls back even while Codefly owns the process", () => {
		// Codefly injects the endpoints of the DEPENDENCIES it started, so an
		// endpoint can legitimately be absent from an owned process — a service's
		// own endpoint always is when the service is not running. Treating
		// ownership as proof of injection and refusing the fallback failed every
		// pipeline test under `codefly test service frontend`.
		expect(
			productGatewayURL(
				runtime({ endpoints: () => [], resolveAddress: () => GATEWAY }),
			),
		).toBe(GATEWAY);
		expect(
			productOrigin(
				runtime({ endpoints: () => [], resolveAddress: () => ORIGIN }),
			),
		).toBe(ORIGIN);
	});
});
