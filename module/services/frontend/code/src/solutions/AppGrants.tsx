"use client";

import { SolutionRoleGrantForm } from "@codefly-dev/saas-ui/solution";
import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useRoleGrants } from "@/features/solution-installations/service/queries";
import { teamQueries } from "@/features/teams/service/queries";
import { useAuth } from "@/lib/auth";
import { readOutcome, readOutcomeMessage } from "@/shared/lib/read-outcome";
import { Button, DelayedLoading } from "@/shared/ui";
import {
	type AppAccess,
	type AppReview,
	appRoleKey,
	type SolutionApp,
} from "./solution-apps";

type Team = { id: string; name: string };

export function AppGrants({
	app,
	access,
	team,
	manage,
	review,
}: {
	app: SolutionApp;
	access: AppAccess;
	team?: Team;
	manage: boolean;
	review: (review: AppReview) => void;
}) {
	const { organizationId = "" } = useAuth();
	const { installationId, digest, revision } = access;
	const teams = useQuery({
		...teamQueries.list(organizationId),
		enabled: manage && !team && !!organizationId,
	});
	const options = team
		? [team]
		: !manage || teams.isError
			? []
			: (teams.data?.teams ?? []);
	const roles = useRoleGrants(organizationId, manage ? [installationId] : []);
	const grants = access.grants.filter(
		(g) => g.app === app.name && (!team || team.id === g.team),
	);
	const name = (id: string) =>
		options.find((item) => item.id === id)?.name || id;

	function request(kind: "grant" | "revoke", id: string, role: string) {
		if (!manage || (role !== "user" && role !== "admin")) return;
		const key = appRoleKey(access.target, app.name, role);
		const held = roles.grants
			.get(installationId)
			?.filter((g) => g.teamId === id);
		const prerequisite = !held
			? "Installation roles could not be verified."
			: held.length
				? `This team holds installation roles ${held.map((g) => g.role).join(", ")}.`
				: "This team has no direct installation role. Members must have installation access separately.";
		review({
			change: {
				kind,
				installationId,
				digest,
				revision,
				app: app.name,
				team: id,
				role,
			},
			label:
				kind === "grant"
					? `Grant ${app.title} ${role} to ${name(id)}`
					: `Revoke ${app.title} ${role} from ${name(id)}`,
			detail:
				kind === "grant"
					? `Role ${key}. ${prerequisite} This grants no installation rights.`
					: `Members may still inherit ${key} through another team.`,
		});
	}

	return (
		<div className="space-y-3 text-sm">
			<p className="text-muted-foreground">
				Members inherit app roles from their teams. Users can run approved
				actions. Admins can inspect grants and suspend this app. Admin alone
				gives no read access.
			</p>
			{!grants.length && (
				<p>
					{team
						? "This team has no role on this app."
						: "No team grants on this app."}
				</p>
			)}
			{grants.map((g) => (
				<div
					className="flex flex-wrap items-center gap-2"
					key={`${g.team}:${g.role}`}
				>
					{manage && !team ? (
						<Link
							className="underline"
							href={`/admin/teams/${encodeURIComponent(g.team)}`}
						>
							{name(g.team)}
						</Link>
					) : (
						name(g.team)
					)}
					<code>{appRoleKey(access.target, app.name, g.role)}</code>
					{manage && (
						<Button
							size="sm"
							variant="outline"
							onClick={() => request("revoke", g.team, g.role)}
						>
							Revoke {g.role}
						</Button>
					)}
				</div>
			))}
			{manage &&
				(team ? (
					<div className="flex gap-2">
						{["user", "admin"]
							.filter((role) => !grants.some((g) => g.role === role))
							.map((role) => (
								<Button
									key={role}
									size="sm"
									variant="outline"
									disabled={roles.pending}
									onClick={() => request("grant", team.id, role)}
								>
									Grant {role}
								</Button>
							))}
					</div>
				) : (
					<>
						<DelayedLoading
							active={teams.isLoading || roles.pending}
							label="Checking team access"
						/>
						{!teams.isPending && !options.length ? (
							<p>
								{readOutcomeMessage(
									readOutcome(teams.isError, teams.error),
									"teams",
									"Create a team before granting access.",
								)}
							</p>
						) : (
							<SolutionRoleGrantForm
								roles={["user", "admin"]}
								subjectLabel="Team"
								subjects={options.map((t) => ({
									kind: "team",
									id: t.id,
									label: t.name,
								}))}
								allowUnlistedSubjects={false}
								busy={teams.isFetching || roles.pending}
								submitLabel="Review app grant"
								onGrant={({ role, teamId }) => request("grant", teamId, role)}
							/>
						)}
					</>
				))}
		</div>
	);
}
