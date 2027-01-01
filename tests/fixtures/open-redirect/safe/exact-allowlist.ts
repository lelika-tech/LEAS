export function GET(request: Request) {
  const page = new URL(request.url).searchParams.get("page");
  return Response.redirect(page === "settings" ? "/settings" : "/account");
}
