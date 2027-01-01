function normalized(raw: string, origin: string) {
  const parsed = new URL(raw, origin);
  if (parsed.origin !== origin) return "/";
  return parsed.pathname + parsed.search + parsed.hash;
}

export function GET(request: Request) {
  const url = new URL(request.url);
  const input = url.searchParams.get("destination") ?? "/";
  const path = normalized(input, url.origin);
  const target = input ? path : "/home";
  return Response.redirect(new URL(target, url.origin));
}
