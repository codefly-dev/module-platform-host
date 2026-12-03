// Exercise the same fixture picker and consent screen a person sees.
export async function approve(context, authorization, name, resource, redirect) {
	const page = await context.newPage();
	page.setDefaultTimeout(20_000);
	const privacy = page.getByRole("dialog", { name: "Your privacy choices" });
	await page.addLocatorHandler(privacy, () => privacy.getByRole("button", { name: "Reject optional" }).click());
	const terms = page.getByRole("dialog").filter({ has: page.getByRole("heading", { name: "Review the current Terms" }) });
	await page.addLocatorHandler(terms, () => terms.getByRole("button", { name: "Accept Terms" }).click());
	await page.goto(authorization.href);
	await page.getByRole("button", { name: new RegExp(name) }).click();
	await page.getByText(resource.href, { exact: true }).waitFor();
	await Promise.all([
		page.waitForURL(url => url.origin + url.pathname === redirect),
		page.getByRole("button", { name: "Allow", exact: true }).click(),
	]);
	return new URL(page.url()).searchParams;
}
