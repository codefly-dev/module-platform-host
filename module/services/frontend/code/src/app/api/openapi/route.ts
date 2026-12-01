import { NextResponse } from "next/server";
import publicSpec from "@/gen/openapi/api.swagger.json";

// Accounts generates this document from its public REST bindings. Bundle it
// with the server route: a standalone frontend has no Accounts checkout.
export function GET() {
	return NextResponse.json(publicSpec);
}
