import { describe, expect, it } from "vitest";
import { GET } from "@/app/api/openapi/route";

describe("public API reference", () => {
	it("serves the generated public surface with no sibling checkout", async () => {
		const response = GET();
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toContain("application/json");
		const document = await response.json();
		expect(document.swagger).toBe("2.0");
		expect(document["x-codefly-rest-schema"]).toBe("saas.rest.surface.v1");
		expect(Object.keys(document.paths).length).toBeGreaterThan(0);
		expect(document.paths).not.toHaveProperty("/v1/permissions:check");
		expect(document.paths).not.toHaveProperty("/v1/identity:resolve");
	});
});
