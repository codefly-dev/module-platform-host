import { signInForScenario } from "./fixture-session";
// The RBAC administration journey end to end: mint a role, grant it to a
// person, confirm the grant on the permissions browser, then take it away from
// that person's own page. Each step reads the surface an administrator reads
// rather than the API, so a page that renders but never wires its mutation
// fails here.

import { expect, type Page, test } from "@playwright/test";
import { resolveConsentPrompt } from "./consent";

const ROLE_NAME = `e2e-rbac-${Date.now()}`;

async function loginAsSuperAdmin(page: Page) {
	await signInForScenario(page, "Sarah Chen");
	await expect(page.getByRole("heading", { name: /^Welcome back/ })).toBeVisible({ timeout: 20000 });
	await resolveConsentPrompt(page);
}

test.describe("RBAC administration", () => {
	test("grant a role, see it in the permissions browser, revoke it from the user", async ({
		page,
	}) => {
		await loginAsSuperAdmin(page);

		// Carol is a member of Acme. A previous scenario may have switched
		// the operator into a different organization.
		const organization = page.getByRole("button", { name: "Organization", exact: true });
		await organization.click();
		await page.getByRole("menuitem", { name: /^Acme Corp/ }).click();
		await expect(organization).toContainText("Acme Corp");

		// 1. Mint a role carrying one permission.
		await page.goto("/admin/roles");
		await expect(page.getByRole("heading", { name: /^Roles$/ })).toBeVisible();
		await page.getByRole("button", { name: /create role/i }).click();
		await page.getByLabel(/name/i).first().fill(ROLE_NAME);
		await page.getByRole("button", { name: /^create$/i }).click();
		const roleLink = page.getByRole("link", { name: ROLE_NAME });
		await expect(roleLink).toBeVisible({ timeout: 15000 });

		// 2. The role's own page edits its permission set in place, which is
		//    what UpdateRole added — delete-and-recreate would lose grants.
		await roleLink.click();
		await page.waitForURL(/\/admin\/roles\/[^/]+$/, { timeout: 15000 });
		await expect(page.getByRole("heading", { name: ROLE_NAME })).toBeVisible();
		await page.getByRole("checkbox", { name: "View people", exact: true }).check();
		await page.getByRole("button", { name: /save changes/i }).click();
		await expect(page.getByText(/updated/i).first()).toBeVisible({
			timeout: 15000,
		});

		// 3. Grant it to a person from their own page.
		await page.goto("/admin/users");
		const userLink = page.getByRole("link", { name: "carol@acme.com", exact: true });
		await userLink.click();
		await page.waitForURL(/\/admin\/users\/[^/]+$/, { timeout: 15000 });
		await page.getByRole("button", { name: /manage roles/i }).click();
		await page.getByRole("combobox", { name: "Grant a role" }).click();
		await page.getByRole("option", { name: ROLE_NAME }).click();
		await page.getByRole("button", { name: /^assign$/i }).click();
		await expect(page.getByText(/role assigned/i)).toBeVisible({
			timeout: 15000,
		});
		await page.getByRole("button", { name: /^done$/i }).click();

		// The effective-permissions table is the "and why" half: the permission
		// is there because that role carries it.
		await expect(page.getByRole("row").filter({ hasText: "View people" }).getByText(ROLE_NAME, { exact: true })).toBeVisible({
			timeout: 15000,
		});
		await expect(page.getByText(ROLE_NAME).first()).toBeVisible();

		// 4. The permissions browser answers the reverse question.
		await page.goto("/admin/permissions");
		await expect(
			page.getByRole("heading", { name: /^Permissions$/ }),
		).toBeVisible();
		await expect(page.getByText(ROLE_NAME).first()).toBeVisible({
			timeout: 15000,
		});

		// 5. Revoke from the user page, and watch the permission leave with it.
		await page.goBack();
		await page.waitForURL(/\/admin\/users\/[^/]+$/, { timeout: 15000 });
		await page.getByRole("button", { name: `Remove ${ROLE_NAME}`, exact: true }).click();
		await page.getByRole("alertdialog", { name: `Remove ${ROLE_NAME}?` })
			.getByRole("button", { name: "Remove role" }).click();
		await expect(page.getByText("Role removed")).toBeVisible({
			timeout: 15000,
		});
		await expect(page.getByText(ROLE_NAME)).toHaveCount(0);
		await expect(page.getByRole("row").filter({ hasText: "View people" })).toHaveCount(0);
	});
});
