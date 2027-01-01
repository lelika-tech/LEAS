function normalized(raw: string) {
  const parsed = new URL(raw, "https://example.test");
  const path = parsed.pathname + parsed.hash;
  return path;
}

export function GET(request: Request) {
  const input = new URL(request.url).searchParams.get("destination") ?? "/";
  const result = normalized(input);
  return Response.redirect(result);
}
