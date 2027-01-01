function normalized(raw: string) {
  const parsed = new URL(raw, "https://example.test");
  return parsed.pathname + parsed.search;
}

export function GET(request: Request) {
  const input = new URL(request.url).searchParams.get("destination") ?? "/";
  const result = normalized(input);
  if (result.startsWith("//") || result.startsWith("/\\")) return Response.redirect("/");
  return Response.redirect(result);
}
