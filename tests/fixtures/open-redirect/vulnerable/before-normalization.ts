import { NextResponse } from "next/server";
function internalPath(raw: string) {
  if (!raw.startsWith("/") || raw.startsWith("//")) return "/library";
  return new URL(raw, "https://example.test").pathname;
}
export function GET(request: Request) {
  return NextResponse.redirect(internalPath(new URL(request.url).searchParams.get("target") ?? ""));
}
