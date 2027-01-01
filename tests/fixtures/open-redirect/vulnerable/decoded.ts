export function GET(request: Request) {
  const raw = new URL(request.url).searchParams.get("dest") ?? "/";
  return Response.redirect(decodeURIComponent(raw));
}
