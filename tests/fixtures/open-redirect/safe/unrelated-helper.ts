function normalized(raw: string) {
  const parsed = new URL(raw, "https://example.test");
  return parsed.origin === "https://example.test" ? "/home" : "/";
}

export function GET(request: Request) {
  const input = new URL(request.url).searchParams.get("destination") ?? "/";
  const result = normalized(input);
  return Response.redirect(result);
}
