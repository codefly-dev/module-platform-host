import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { assertInventorySources } from "../services/frontend/code/scripts/ui-inventory.mjs";

test("ui-inventory.json accounts for every frontend source family", () => {
  const root = join(import.meta.dirname, "../services/frontend/code");
  const inventory = JSON.parse(readFileSync(join(root, "ui-inventory.json"), "utf8"));
  assertInventorySources(root, inventory.families);
});

test("inventory reports missing, stale and duplicate paths and excludes test files", (t) => {
  const root = mkdtempSync(join(tmpdir(), "ui-inventory-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const dir of [
    "src/components/__tests__", "src/shared/ui", "src/features", "src/app",
    "packages/codefly-ui/src", "packages/saas-ui/src",
  ]) {
    mkdirSync(join(root, dir), { recursive: true });
  }
  const panel = { source: "src/shared/ui/panel.tsx" };
  const icon = { source: "packages/saas-ui/src/icon.tsx" };
  for (const file of [
    panel.source, icon.source, "src/components/__tests__/fixture.tsx",
    "src/shared/ui/panel.test.tsx", "src/shared/ui/index.ts",
  ]) {
    writeFileSync(join(root, file), "");
  }
  assertInventorySources(root, [panel, icon]);
  assert.throws(() => assertInventorySources(root, [icon]), /missing.*panel\.tsx/);
  assert.throws(() => assertInventorySources(root, [panel]), /missing.*icon\.tsx/);
  assert.throws(() => assertInventorySources(root, [panel, icon, panel]), /duplicate.*panel\.tsx/);
  rmSync(join(root, icon.source));
  assert.throws(() => assertInventorySources(root, [panel, icon]), /stale.*icon\.tsx/);
});
