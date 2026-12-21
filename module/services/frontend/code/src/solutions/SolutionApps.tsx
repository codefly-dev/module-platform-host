"use client";

import Link from "next/link";
import { type ReactNode, useState } from "react";
import { useAuth } from "@/lib/auth";
import {
	Badge,
	Banner,
	Button,
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
	ConfirmDialog,
	ErrorState,
	Spinner,
	useLoadingPhase,
} from "@/shared/ui";
import { AppGrants } from "./AppGrants";
import { AppView } from "./AppView";
import {
	type AppAccess,
	type AppReview,
	appRoleKey,
	type SolutionApp,
} from "./solution-apps";
import { useAppSession } from "./use-app-session";

type Surface =
	| { kind: "setup" }
	| { kind: "team"; id: string; name: string }
	| { kind: "viewer"; ordinary?: ReactNode };

type Props = { installationId: string; surface: Surface };

function refusal(status: number) {
	switch (status) {
		case 401:
			return "Sign in again to use apps.";
		case 403:
			return "You don’t have access to this app or action. Check your team membership and installation role.";
		case 404:
			return "This app is no longer available.";
		case 409:
			return "App access changed or the action expired. Refresh and review the current revision before trying again.";
		case 400:
			return "The host refused this app request.";
		default:
			return "Couldn’t verify app access. Refresh to check the current state.";
	}
}

// Local state only. Drop grants, confirmations, tickets and results together
// when the installation, team or acting authority changes.
export function SolutionApps(props: Props) {
	const { authority } = useAuth();
	const { installationId, surface } = props;
	const team = surface.kind === "team" ? surface.id : "";
	return (
		<AppSession
			key={JSON.stringify([authority, installationId, surface.kind, team])}
			{...props}
		/>
	);
}

function AppSession({ installationId, surface }: Props) {
	const { impersonation, castTeamId, roleView, sessionRead } = useAuth();
	const own =
		sessionRead === "confirmed" &&
		!impersonation.isImpersonating &&
		!castTeamId &&
		!roleView.length;
	const { state, send } = useAppSession(installationId);
	const loading = useLoadingPhase(state.kind === "pending");

	if (loading.indicator) return <Spinner label="Checking app access" />;
	if (loading.quiet || state.kind === "pending") return null;
	const refresh = (
		<Button
			variant="outline"
			size="sm"
			onClick={() => void send({ kind: "inspect", installationId })}
		>
			Refresh apps
		</Button>
	);
	if (state.kind === "error")
		return (
			<div className="space-y-3 p-4">
				<ErrorState
					title="App access unavailable"
					detail={refusal(state.status)}
				/>
				{refresh}
			</div>
		);
	if (state.kind === "ordinary" || !state.access.protected) {
		if (surface.kind === "viewer")
			return (
				surface.ordinary ?? <p>This installation has no protected apps.</p>
			);
		if (
			surface.kind !== "setup" ||
			state.kind === "ordinary" ||
			!state.access.manager ||
			!state.access.availableDigest
		)
			return null;
	}
	return (
		<AppList
			state={state}
			surface={surface}
			own={own}
			send={send}
			refresh={refresh}
		/>
	);
}

type Session = ReturnType<typeof useAppSession>;
function AppList({
	state,
	surface,
	own,
	send,
	refresh,
}: {
	state: Extract<Session["state"], { kind: "ready" }>;
	surface: Surface;
	own: boolean;
	send: Session["send"];
	refresh: ReactNode;
}) {
	const [review, setReview] = useState<AppReview>();
	const { access, opened } = state;
	const { installationId, revision, apps, target, availableDigest } = access;
	const viewer = surface.kind === "viewer";

	const effect = access.protected
		? "Approving the new release removes all existing app grants. Reassign teams after review. Protection stays on."
		: "Activation closes the ordinary page and all previous access paths for this installation.";
	const warning =
		effect +
		" Approval creates empty user and admin teams for each app. No members are added. Existing teams need an explicit grant.";
	const approval = access.protected
		? "Approve new release"
		: "Activate protection";
	return (
		<Card>
			<CardHeader>
				<div className="flex flex-wrap items-center justify-between gap-2">
					<CardTitle>
						{access.protected ? "Protected apps" : "Review app protection"} ·{" "}
						{target}
					</CardTitle>
					{refresh}
				</div>
				<CardDescription>
					{access.protected && !availableDigest
						? `Revision ${revision}. Team membership and an installation role are both required.`
						: warning}
				</CardDescription>
				{(!viewer || (surface.ordinary && access.manager)) &&
					access.protected && (
						<Link
							className="text-sm underline"
							href={`/solution-apps/${encodeURIComponent(installationId)}`}
						>
							View my apps
						</Link>
					)}
			</CardHeader>
			<CardContent className="space-y-4">
				{state.saved && <Banner tone="success" title="App access updated" />}
				{!own && (
					<p>Use your own confirmed session to run actions or change access.</p>
				)}
				{!apps.length && (
					<p>
						No apps are available to you. Ask the installation manager about
						team access.
					</p>
				)}
				{apps.map((app) => (
					<AppPanel
						key={app.name}
						app={app}
						access={access}
						opened={opened}
						own={own}
						surface={surface}
						send={send}
						review={setReview}
					/>
				))}
				{availableDigest &&
					surface.kind !== "team" &&
					(!viewer || !surface.ordinary) && (
						<>
							<ul className="break-all text-sm">
								{apps.map((app) => (
									<li key={app.name}>
										<code>{appRoleKey(target, app.name, "user")}</code>
										{" · "}
										<code>{appRoleKey(target, app.name, "admin")}</code>
									</li>
								))}
							</ul>
							<p className="break-all text-sm">
								Reviewed digest <code>{availableDigest}</code>
							</p>
							<Button
								disabled={!own || !apps.length}
								onClick={() =>
									setReview({
										change: {
											kind: "activate",
											installationRevision: access.installationRevision,
											installationId,
											revision,
											digest: availableDigest,
										},
										label: approval,
										detail: warning,
									})
								}
							>
								{approval}
							</Button>
						</>
					)}
				{state.result && (
					<pre className="max-h-96 overflow-auto rounded-lg bg-muted p-4 text-sm">
						{state.result}
					</pre>
				)}
				{review && own && (
					<ConfirmDialog
						open
						onOpenChange={(open) => {
							if (!open) setReview(undefined);
						}}
						title={`${review.label}?`}
						description={
							<span className="block break-words">
								{review.detail} This change is audited. {target} · revision{" "}
								{revision} ·{" "}
								<code className="break-all">{review.change.digest}</code>
							</span>
						}
						confirmLabel={review.label}
						destructive={
							review.change.kind !== "grant" && review.change.kind !== "resume"
						}
						onConfirm={() => void send(review.change)}
					/>
				)}
			</CardContent>
		</Card>
	);
}

function AppPanel({
	app,
	access,
	opened,
	own,
	surface,
	send,
	review,
}: {
	app: SolutionApp;
	access: AppAccess;
	opened?: string;
	own: boolean;
	surface: Surface;
	send: Session["send"];
	review: (review: AppReview) => void;
}) {
	const { installationId, digest, revision, manager } = access;
	const version = { installationId, digest, revision };
	const viewer = surface.kind === "viewer";
	const team = surface.kind === "team" ? surface : undefined;
	const active = opened === app.name && app.user && !app.suspended && own;
	// Installation managers need not hold the organization permission that
	// opens Admin. The signed-in installation link also serves those managers.
	const canManage = manager && (!viewer || !surface.ordinary);
	const suspendLabel = `${app.suspended ? "Resume" : "Suspend"} ${app.title}`;

	function reviewSuspension() {
		review({
			change: {
				...version,
				kind: app.suspended ? "resume" : "suspend",
				app: app.name,
			},
			label: suspendLabel,
			detail: app.suspended
				? "Current grants will take effect again."
				: "This stops access for everyone using this app. Only the installation manager can resume it.",
		});
	}

	return (
		<section className="space-y-3 rounded-lg border p-4">
			<div className="flex flex-wrap items-center gap-2">
				{!active && <h3 className="font-semibold">{app.title}</h3>}
				<Badge variant="secondary">{app.name}</Badge>
				{app.suspended && <Badge variant="secondary">Suspended</Badge>}
				{app.user && <Badge variant="secondary">User</Badge>}
				{app.admin && <Badge variant="secondary">Admin</Badge>}
			</div>
			{access.availableDigest ? (
				<ul>
					{app.actions.map((action) => (
						<li key={action.operation}>
							{action.label} · {action.operation}
						</li>
					))}
				</ul>
			) : (
				<>
					{viewer &&
						app.user &&
						!app.suspended &&
						own &&
						(active ? (
							<OpenedApp
								app={app}
								run={(operation, ticket) =>
									void send({
										kind: "run",
										...version,
										app: app.name,
										operation,
										ticket,
									})
								}
							/>
						) : (
							<Button
								onClick={() =>
									void send({ kind: "open", installationId, app: app.name })
								}
							>
								Open {app.title}
							</Button>
						))}
					{viewer && !app.user && (
						<p>A user grant is required to run actions.</p>
					)}
					{(canManage || app.admin) && (
						<AppGrants
							app={app}
							access={access}
							team={team}
							manage={canManage && own}
							review={review}
						/>
					)}
					{!team && own && (canManage || (app.admin && !app.suspended)) && (
						<Button variant="outline" size="sm" onClick={reviewSuspension}>
							{suspendLabel}
						</Button>
					)}
				</>
			)}
		</section>
	);
}

function OpenedApp({
	app,
	run,
}: {
	app: SolutionApp;
	run: (operation: string, ticket: string) => void;
}) {
	const callbacks = new Map<string, () => void>();
	const actions = app.actions.flatMap(({ label, operation, ticket }) => {
		if (!ticket) return [];
		callbacks.set(operation, () => run(operation, ticket));
		return [{ label, operation }];
	});
	if (!actions.length)
		return <p role="alert">No approved actions are available.</p>;
	return (
		<AppView input={{ title: app.title, actions }} callbacks={callbacks} />
	);
}
