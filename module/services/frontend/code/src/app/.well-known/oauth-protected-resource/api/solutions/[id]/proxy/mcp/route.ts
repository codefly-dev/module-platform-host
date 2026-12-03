import { GET as solutionProxy } from "@/app/api/solutions/[id]/proxy/[...path]/route";

export const dynamic = "force-dynamic";

// RFC 9728 path insertion. A client can start discovery before receiving the
// challenge. Both URLs must read the same gateway-owned resource document.
export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
	const { id } = await context.params;
	return solutionProxy(request, {
		params: Promise.resolve({ id, path: [".well-known", "oauth-protected-resource"] }),
	});
}
