export function GET(request: Request) {
  const url = new URL("/library", request.url);
  url.searchParams.set("search", new URL(request.url).searchParams.get("q") ?? "");
  return Response.redirect(url);
}
