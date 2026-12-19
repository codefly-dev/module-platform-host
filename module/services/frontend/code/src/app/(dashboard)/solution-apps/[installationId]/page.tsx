import { Page, PageHeader } from "@/shared/ui";
import { SolutionApps } from "@/solutions/SolutionApps";

export default async function AppsPage({
	params,
}: {
	params: Promise<{ installationId: string }>;
}) {
	const { installationId } = await params;
	return (
		<Page>
			<PageHeader title="Solution apps" />
			<SolutionApps
				installationId={installationId}
				surface={{ kind: "viewer" }}
			/>
		</Page>
	);
}
