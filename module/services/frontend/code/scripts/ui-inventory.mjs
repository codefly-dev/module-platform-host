import { readdirSync } from "node:fs";
import { join, posix } from "node:path";

const roots = [
	"src/components",
	"src/shared",
	"src/features",
	"src/app",
	"packages/codefly-ui/src",
	"packages/saas-ui/src",
];

function components(root, directory) {
	const entries = readdirSync(join(root, directory), { withFileTypes: true });
	return entries.flatMap((entry) => {
		if (entry.name === "__tests__") return [];
		const file = posix.join(directory, entry.name);
		if (entry.isDirectory()) return components(root, file);
		return file.endsWith(".tsx") && !file.includes(".test.") ? [file] : [];
	});
}

// The early Node check and the frontend suite must agree before and after npm ci.
export function assertInventorySources(root, families) {
	const missing = new Set(roots.flatMap((dir) => components(root, dir)));
	const seen = new Set();
	const errors = [];
	for (const { source } of families) {
		if (seen.has(source)) errors.push(`duplicate entry ${source}`);
		else if (!missing.delete(source)) errors.push(`stale entry ${source}`);
		seen.add(source);
	}
	for (const file of missing) errors.push(`missing entry ${file}`);
	if (errors.length) {
		throw new Error(`Update ui-inventory.json\n${errors.join("\n")}`);
	}
}
