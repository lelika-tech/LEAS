function normalized(raw: string) {
  const parsed = new URL(raw, "https://example.test");
  const result = parsed.pathname + parsed.search + parsed.hash;
  if (result.startsWith("//") || result.startsWith("/\\")) return "/";
  return result;
}

export function GET(request: Request) {
  const input = new URL(request.url).searchParams.get("destination") ?? "/";
  return Response.redirect(normalized(input));
}
