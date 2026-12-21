import { z } from "zod";

const id = z
	.string()
	.min(1)
	.refine((s) => s.trim() === s && !/[\r\n\t\0]/.test(s));
const slug = z
	.string()
	.max(63)
	.regex(/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/);
const role = z.enum(["user", "admin"]);
export function appRoleKey(
	solution: string,
	app: string,
	value: z.infer<typeof role>,
) {
	return [solution, app, value].join(".");
}
const grant = { app: slug, team: id, role };
const installation = { installationId: id };
const version = { digest: id, revision: z.int().positive() };
const scoped = { ...installation, ...version, app: slug };

export const appRequest = z.discriminatedUnion("kind", [
	z.strictObject({ kind: z.literal("inspect"), ...installation }),
	z.strictObject({ kind: z.literal("open"), ...installation, app: slug }),
	z.strictObject({
		kind: z.literal("activate"),
		...installation,
		digest: id,
		revision: z.int().nonnegative(),
		installationRevision: z.int().positive(),
	}),
	z.strictObject({
		kind: z.enum(["grant", "revoke"]),
		...installation,
		...version,
		...grant,
	}),
	z.strictObject({ kind: z.enum(["suspend", "resume"]), ...scoped }),
	z.strictObject({
		kind: z.literal("run"),
		...scoped,
		operation: id,
		ticket: id,
	}),
]);

const action = z.strictObject({
	label: z.string().min(1),
	operation: id,
	ticket: id.optional(),
});
const app = z.strictObject({
	name: slug,
	title: z.string().min(1),
	user: z.boolean(),
	admin: z.boolean(),
	suspended: z.boolean(),
	actions: z.array(action),
});
export const appAccess = z.strictObject({
	...installation,
	target: slug,
	protected: z.boolean(),
	manager: z.boolean(),
	revision: z.int().nonnegative(),
	installationRevision: z.int().positive(),
	digest: z.string(),
	availableDigest: id.optional(),
	apps: z.array(app),
	grants: z.array(z.strictObject(grant)),
});

export type AppRequest = z.infer<typeof appRequest>;
export type AppAccess = z.infer<typeof appAccess>;
export type SolutionApp = AppAccess["apps"][number];
type AppChange = Exclude<AppRequest, { kind: "inspect" | "open" | "run" }>;
export type AppReview = { change: AppChange; label: string; detail: string };
