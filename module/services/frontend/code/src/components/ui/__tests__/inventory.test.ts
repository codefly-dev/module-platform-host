import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { assertInventorySources } from "../../../../scripts/ui-inventory.mjs";
import inventory from "../../../../ui-inventory.json";

it("accounts for every host and owner React source family", () => {
	assertInventorySources(process.cwd(), inventory.families);
});

describe("inventory evidence", () => {
	for (const family of inventory.families) {
		it(family.source, () => {
			expect(family.owner).not.toBe("");
			expect(family.reason).not.toBe("");
			expect([
				"already canonical",
				"promote",
				"reconcile",
				"keep feature-local",
				"remove because unused",
			]).toContain(family.disposition);
			for (const story of family.stories) {
				expect(readFileSync(story.file, "utf8")).toMatch(
					new RegExp(`export const ${story.export}\\b`),
				);
			}
			if (family.stories.length === 0) expect(family.coverage).toBe("missing");
		});
	}
});
