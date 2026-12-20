"use client";

import {
	isHumanInstallationRole,
	roleAbilities,
} from "@codefly-dev/saas-ui/solution";
import { createClient } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";
import { teamQueries } from "@/features/teams/service/queries";
import { OfferService } from "@/gen/host/installation/v1/installation_pb";
import type {
	AvailableSolution,
	ReviewedSolutionInstall,
} from "@/gen/saas/accounts/v1/installations_pb";
import { useAuth } from "@/lib/auth";
import { apiTransport } from "@/lib/connect/transport";
import { useInstallationService } from "@/lib/hooks/use-api-client";
import { reviewSources } from "@/shared/lib/reuse-graph";
import {
	Button,
	Checkbox,
	DelayedLoading,
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
	ErrorState,
	Label,
} from "@/shared/ui";
import { ReuseGraph } from "@/shared/ui/reuse-graph";
import {
	assertMatchingOffer,
	moduleConsentText,
	reviewFailure,
} from "../model/install-review";
import { hostRefusal, releaseText } from "../model/installations";
import {
	type InstallAccess,
	roleTeamsOf,
	teamAssignment,
} from "../model/team-assignment";
import { DeclaredAccess } from "./declared-access";
import {
	RoleReach,
	SupportingModules,
	TechnicalAccess,
	UpdateAsks,
} from "./install-review-summary";
import { InstallationTeamAssignment } from "./installation-team-assignment";
import { useTargetTitles } from "./target-name";

const offers = createClient(OfferService, apiTransport);

/**
 * The review of a role-gated target before it is installed: a solution, or a
 * module page declaring roles, which the host reviews and installs alike. The
 * cached review survives dismissal; only an explicit new review replaces it.
 * With `upgrade`, the same review approves a newer release on the existing
 * installation: the host keeps the installation active and its team grants.
 * A fresh install also says who gets access: the host gives each declared
 * role to a team and the installer joins the teams of the roles they tick.
 */
export function InstallSolutionDialog({
	orgId,
	solution,
	onSubmit,
	isPending,
	error,
	onClose,
	upgrade = false,
}: {
	orgId: string;
	solution: AvailableSolution;
	onSubmit: (review: ReviewedSolutionInstall, access: InstallAccess) => void;
	isPending: boolean;
	error?: string;
	onClose: () => void;
	upgrade?: boolean;
}) {
	const service = useInstallationService();
	// Each role reads as the target's ("<Title> admin"), by this host's title.
	const title =
		useTargetTitles().get(solution.routeAlias) ?? solution.routeAlias;
	const { user } = useAuth();
	const top = useRef<HTMLDivElement>(null);
	const approveId = useId();
	const [chosen, setChosen] = useState<Record<string, string>>({});
	const [untaken, setUntaken] = useState<ReadonlySet<string>>(new Set());
	const [approved, setApproved] = useState(false);
	const [submitted, setSubmitted] = useState(false);
	const review = useQuery({
		queryKey: ["solution-install-review", orgId, user?.id, solution.targetId],
		queryFn: async () => {
			const consent = await service.reviewSolutionInstall({
				orgId,
				targetId: solution.targetId,
			});
			const offer = await offers.reviewOffer({
				organizationId: orgId,
				target: consent.target,
			});
			assertMatchingOffer(consent, offer);
			const modules = consent.modules.map((module) => ({
				module,
				access: module.required ? moduleConsentText(module.scope) : [],
			}));
			return { consent, offer, modules };
		},
		staleTime: Infinity,
		retry: false,
		refetchOnWindowFocus: false,
		refetchOnReconnect: false,
	});
	const data = !review.isError && !review.isFetching ? review.data : undefined;
	const teams = useQuery({
		...teamQueries.list(orgId),
		enabled: !upgrade && Boolean(orgId),
	});
	const teamList = teams.data?.teams ?? [];
	const roles =
		data?.offer.roles
			.map((role) => role.name)
			.filter(isHumanInstallationRole) ?? [];
	const target = data?.offer.target ?? "";
	const assignment = teamAssignment(target, roles, teamList, chosen);
	const access: InstallAccess = upgrade
		? { roleTeams: {}, installerRoles: [] }
		: {
				roleTeams: roleTeamsOf(assignment),
				installerRoles: roles.filter((role) => !untaken.has(role)),
			};
	return (
		<Dialog open onOpenChange={(open) => !open && onClose()}>
			{/* Focus lands on the dialog itself, never on a control further
			    down, so a short screen opens it at its top. */}
			<DialogContent
				ref={top}
				initialFocus={top}
				className="max-h-[85vh] overflow-y-auto sm:max-w-[760px]"
			>
				<DialogHeader>
					<DialogTitle>
						{upgrade ? "Update" : "Install"} {solution.routeAlias}
					</DialogTitle>
					<DialogDescription
						title={data?.consent.release ?? releaseText(solution)}
					>
						Version{" "}
						{data?.consent.release.split("@").pop() || solution.releaseVersion}.{" "}
						{upgrade
							? "It asks for more than you approved. Review what it adds; it stays installed, and everyone keeps the access you approved until you update."
							: "Review what each role can do and who gets it, then install."}
					</DialogDescription>
				</DialogHeader>
				<DelayedLoading
					active={review.isFetching}
					label="Preparing required access"
				/>
				{review.isError && (
					<ErrorState
						title="Couldn't prepare this review"
						detail={reviewFailure(review.error, hostRefusal)}
					/>
				)}
				{data && (
					<div className="min-w-0 space-y-4 text-sm">
						<ReuseGraph
							kind={solution.kind}
							sources={reviewSources(data.consent)}
						/>
						{upgrade && (
							<UpdateAsks
								offer={data.offer}
								title={title}
								approved={data.consent.approvedRoles}
							/>
						)}
						{(upgrade || roles.length === 0) && (
							<RoleReach offer={data.offer} title={title} />
						)}
						{!upgrade && roles.length > 0 && (
							<InstallationTeamAssignment
								assignment={assignment}
								conventional={teamAssignment(target, roles, teamList, {})}
								teams={teamList}
								taken={new Set(access.installerRoles)}
								abilities={roleAbilities(target, data.offer.roles)}
								title={title}
								teamsError={
									teams.isError ? hostRefusal(teams.error) : undefined
								}
								disabled={isPending}
								onChoose={(role, teamId) =>
									setChosen(({ [role]: _, ...rest }) =>
										teamId ? { ...rest, [role]: teamId } : rest,
									)
								}
								onTake={(role, take) =>
									setUntaken((current) => {
										const next = new Set(current);
										if (take) next.delete(role);
										else next.add(role);
										return next;
									})
								}
							/>
						)}
						<DeclaredAccess
							subject={solution.kind === "module" ? "module" : "solution"}
							installationRole={data.consent.installationRole}
							offer={data.offer}
						/>
						<SupportingModules
							modules={data.modules.map(({ module }) => module)}
						/>
						<TechnicalAccess offer={data.offer} modules={data.modules} />
						<div className="flex items-start gap-2">
							<Checkbox
								id={approveId}
								className="mt-0.5"
								checked={approved}
								onCheckedChange={(checked) => setApproved(checked === true)}
								disabled={isPending}
							/>
							<Label htmlFor={approveId} className="leading-normal">
								I approve this {upgrade ? "release" : "solution"} and the access
								it and its supporting modules require, including the technical
								details.
							</Label>
						</div>
					</div>
				)}
				{error && (
					<ErrorState
						title={upgrade ? "It was not updated" : "It was not installed"}
						detail={`${error} The original review is retained. Retry it after a temporary failure, or review again if access has changed.`}
					/>
				)}
				<DialogFooter>
					<Button variant="outline" onClick={onClose}>
						Cancel
					</Button>
					<Button
						variant="outline"
						disabled={isPending || review.isFetching}
						onClick={() => {
							setApproved(false);
							setSubmitted(false);
							void review.refetch();
						}}
					>
						Review again
					</Button>
					<Button
						disabled={!data || !approved || isPending}
						onClick={() => {
							if (data) {
								setSubmitted(true);
								// The host records this access with the installation and
								// applies it once setup is active, whoever resumes it.
								onSubmit(data.consent, access);
							}
						}}
					>
						{isPending
							? upgrade
								? "Updating…"
								: "Installing…"
							: submitted || error
								? upgrade
									? "Retry approved update"
									: "Retry approved installation"
								: upgrade
									? "Update"
									: "Install"}
					</Button>
				</DialogFooter>
			</DialogContent>
		</Dialog>
	);
}
