function internalPath(raw: string) {
  const target = new URL(raw, "https://example.test").pathname;
  if (target.startsWith("//") || target.startsWith("/\\")) return "/library";
  return target;
}
export function GET(request: Request) {
  return Response.redirect(internalPath(new URL(request.url).searchParams.get("target") ?? ""));
}
