import { expect, type Page, test } from "@playwright/test";
import { productOrigin } from "../../src/test/codefly-endpoints";
import { resolveConsentPrompt } from "./consent";
import { signInForScenario } from "./fixture-session";

// Wait for the dashboard to render before exercising its controls.
async function loginAs(page: Page, fixtureName: string) {
	await signInForScenario(page, fixtureName);
	await expect(page.getByRole("heading", { name: /^Welcome back/ })).toBeVisible({ timeout: 20000 });
	await resolveConsentPrompt(page);
}

test.describe("admin golden path", () => {
	test("the resolved frontend origin matches the browser base URL", async ({
		baseURL,
	}) => {
		expect(baseURL).toBe(productOrigin());
	});

	test("super_admin sees the conditional admin tile on the dashboard", async ({
		page,
	}) => {
		// The dashboard root (/) must show an "Admin panel" CTA for
		// admin+ users and hide it from regular members. This is the main
		// "module constraint" check — saas-starter UI must only show up
		// conditionally on the host app's dashboard.
		await loginAs(page, "Sarah Chen");
		await expect(
			page.getByRole("heading", { name: /administration/i }),
		).toBeVisible();
		await expect(page.getByText("Admin panel")).toBeVisible();
	});

	test("regular member does NOT see the admin tile", async ({ page }) => {
		await loginAs(page, "Bob Williams");
		await expect(
			page.getByRole("heading", { name: /administration/i }),
		).toHaveCount(0);
		await expect(page.getByText("Admin panel")).toHaveCount(0);
	});

	test("super_admin can open the admin hub and see Users & access + Platform sections", async ({
		page,
	}) => {
		await loginAs(page, "Sarah Chen");
		// Navigate via the conditional CTA we just verified.
		await page.getByText("Admin panel").click();
		await page.waitForURL(/\/admin\/?$/, { timeout: 10000 });
		await expect(
			page.getByRole("heading", { name: "Administration", level: 1, exact: true }),
		).toBeVisible();
		// Check the overview sections independently of the sidebar labels.
		await expect(
			page.getByRole("heading", { name: "Users & access", level: 2, exact: true }),
		).toBeVisible();
		await expect(
			page.getByRole("heading", { name: "Platform", level: 2, exact: true }),
		).toBeVisible();
	});

	test("full admin → users list round trip", async ({ page }) => {
		// Walks: login → /admin → /admin/users → something rendered.
		// Exercises the full stack: role-gated (admin) layout, Connect-ES
		// query to the api service, api's auth middleware, the new Redis
		// cache on requireOrgMember, and the authz check itself.
		await loginAs(page, "Sarah Chen");
		await page.goto("/admin");
		await page.waitForURL(/\/admin\/?$/);
		// exact: true — the sidebar also has "Platform Users" + the
		// /admin "Users Search users, suspend," card link.
		await page.getByRole("link", { name: "Users", exact: true }).click();
		await page.waitForURL(/\/admin\/users/);
		// The page must at least render a heading; the data-grid below
		// requires authenticated API calls that this test validates as a
		// side effect.
		await expect(page.locator("h1, h2").first()).toBeVisible();
	});
});
