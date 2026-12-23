import { signInForScenario } from "./fixture-session";
// Exercise subscription management through the frontend and gateway.
// The fixture supplies two administrators with different MFA assurance.

import { expect, type Page, test } from "@playwright/test";
import { resolveConsentPrompt } from "./consent";

async function loginAsAdmin(page: Page, name: "Sarah Chen" | "Alice Johnson") {
	await signInForScenario(page, name);
	await expect(page.getByRole("heading", { name: /^Welcome back/ })).toBeVisible({ timeout: 20000 });
	await resolveConsentPrompt(page);
	await expect
		.poll(async () =>
			(await page.context().cookies()).some(
				(item) => item.name === "codefly_rt" && item.value.length > 0,
			),
		)
		.toBe(true);
}

test.describe("Webhooks admin page", () => {
	test.beforeEach(async ({ page }) => {
		await loginAsAdmin(page, "Sarah Chen");
	});

	test("shows the authenticated organization's webhooks by default", async ({
		page,
	}) => {
		await page.getByRole("button", { name: "Admin", exact: true }).click();
		await page.getByRole("link", { name: "Webhooks" }).click();
		await page.waitForURL(/\/admin\/webhooks/);

		// Heading visible. exact: true — the EmptyState title also
		// contains "Webhooks" ("Select an organization to view webhooks"),
		// so a non-exact match would trigger a strict-mode violation.
		await expect(
			page.getByRole("heading", { name: "Webhooks", exact: true }),
		).toBeVisible();

		await expect(
			page.getByText(/select an organization to view webhooks/i),
		).toHaveCount(0);
		await expect(
			page.getByRole("button", { name: /create webhook/i }),
		).toBeVisible();
	});

	test("picking an org reveals the table + Create button", async ({ page }) => {
		await page.goto("/admin/webhooks");

		// OrgSelector is the kit's Select (Base UI primitive) — opens an
		// in-page popover, options arrive once useOrganizations resolves.
		const trigger = page.getByRole("combobox").first();
		await trigger.click();
		await page
			.getByRole("option", { name: /acme corp/i })
			.click({ timeout: 15_000 });

		// Empty state goes away, Create button appears.
		await expect(
			page.getByText(/select an organization to view webhooks/i),
		).toHaveCount(0);
		await expect(
			page.getByRole("button", { name: /create webhook/i }),
		).toBeVisible();
	});
});

async function pickAcmeOrg(page: Page) {
	await page.goto("/admin/webhooks");
	const trigger = page.getByRole("combobox").first();
	await trigger.click();
	await page
		.getByRole("option", { name: /acme corp/i })
		.click({ timeout: 15_000 });
	await expect(
		page.getByRole("button", { name: /create webhook/i }),
	).toBeVisible();
}

// Each v2 test creates its own webhook with a unique URL so replay
// counts and rotate dialogs don't collide across tests.
async function createWebhook(page: Page, url: string) {
	await page.getByRole("button", { name: /create webhook/i }).click();
	await page.getByLabel(/endpoint url/i).fill(url);
	// EventUserCreated uses the description from the Accounts event registry.
	await page.getByRole("checkbox", { name: "A user was provisioned by an administrator." }).check();
	await page
		.getByRole("button", { name: /^create webhook$/i })
		.last()
		.click();
	// The toast is the cleanest "create RPC succeeded" signal — without
	// it, tanstack-query may not have invalidated the list yet.
	await expect(page.getByText(/^webhook created$/i)).toBeVisible({
		timeout: 10_000,
	});

	// Create returns the signing secret once, using the same guarded dialog as
	// rotation. Acknowledge it before interacting with the table behind the
	// modal; the page is intentionally inert until the operator copies it.
	const secretDialog = page.getByRole("dialog", {
		name: /new signing secret/i,
	});
	await expect(secretDialog).toBeVisible();
	await secretDialog.getByRole("button", { name: /copy secret/i }).click();
	await secretDialog.getByRole("button", { name: /i've saved it/i }).click();
	await expect(secretDialog).toHaveCount(0);

	await page.reload();
	await expect(actionsTriggerForUrl(page, url)).toBeVisible({
		timeout: 10_000,
	});
}

// Use the trigger's exact accessible name so retries remain deterministic even
// when a developer keeps fixture data from an earlier local run.
function actionsTriggerForUrl(page: Page, url: string) {
	return page.getByRole("button", { name: `Actions for ${url}`, exact: true });
}

test.describe("Webhooks v2 — replay + rotate", () => {
	test("Replay re-fires the delivery and a new attempt row appears", async ({
		page,
	}) => {
		await loginAsAdmin(page, "Sarah Chen");
		await pickAcmeOrg(page);
		const url = `https://example.com/webhook-replay-${Date.now()}`;
		await createWebhook(page, url);

		// Queue a delivery, then inspect its persisted row before replaying it.
		await actionsTriggerForUrl(page, url).click();
		await page.getByRole("menuitem", { name: /^test$/i }).click();
		await expect(page.getByText(/test delivery queued/i)).toBeVisible({
			timeout: 10_000,
		});

		// Click the row itself to open the deliveries inspector.
		await page
			.getByRole("row", {
				name: new RegExp(url.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"),
			})
			.click();

		const panel = page.getByRole("region", {
			name: `Deliveries for ${url}`,
			exact: true,
		});
		await expect(panel).toBeVisible({
			timeout: 10_000,
		});

		const deliveryRows = panel.getByRole("button", { name: /^Delivery: / });
		await expect(deliveryRows.first()).toBeVisible({ timeout: 10_000 });
		const beforeCount = await deliveryRows.count();
		expect(beforeCount).toBeGreaterThanOrEqual(1);

		// The detail pane on the right has the Replay button — there's
		// exactly one in the panel.
		await page.getByRole("button", { name: /^replay$/i }).click();
		await expect(page.getByText(/replay queued/i)).toBeVisible({
			timeout: 10_000,
		});

		// The replay mutation invalidates and refetches this subscription's list.
		await expect(deliveryRows).toHaveCount(beforeCount + 1, {
			timeout: 10_000,
		});
	});

	async function rotateSecret(page: Page) {
		await pickAcmeOrg(page);
		const url = `https://example.com/webhook-rotate-${Date.now()}`;
		await createWebhook(page, url);

		await actionsTriggerForUrl(page, url).click();
		await page.getByRole("menuitem", { name: /rotate secret/i }).click();
		const confirm = page.getByRole("alertdialog", { name: "Rotate signing secret?" });
		await expect(confirm).toContainText(url);
		const rotation = page.waitForResponse(response =>
			response.url().endsWith(".WebhookService/RotateSecret") &&
			response.request().method() === "POST",
		);
		await confirm.getByRole("button", { name: "Rotate secret" }).click();
		return rotation;
	}

	test("Rotate secret succeeds with fresh MFA", async ({ page }) => {
		await loginAsAdmin(page, "Sarah Chen");
		const rotation = await rotateSecret(page);
		expect(rotation.status()).toBe(200);
		await expect(page.getByRole("dialog", { name: "New signing secret" })).toBeVisible();
	});

	test("Rotate secret requires fresh MFA assurance", async ({ page }) => {
		// Alice is an Acme admin without the verified factor seeded for Sarah.
		await loginAsAdmin(page, "Alice Johnson");
		const refusal = await rotateSecret(page);
		expect(refusal.status()).toBe(400);
		expect(await refusal.json()).toMatchObject({
			code: "failed_precondition",
			message: "mfa_required",
		});
		// Show the operator a safe explanation while keeping the wire reason private.
		await expect(page.getByText(/Couldn't rotate the signing secret/)).toBeVisible();
		await expect(page.getByText(/mfa_required/)).toHaveCount(0);
		await expect(page.getByRole("dialog", { name: "New signing secret" })).toHaveCount(0);
	});
});
