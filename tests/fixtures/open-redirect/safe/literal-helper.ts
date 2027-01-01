function selectPage(raw: string) {
  return raw === "prefs" ? "/preferences" : "/dashboard";
}
export function GET(request: Request) {
  return Response.redirect(selectPage(new URL(request.url).searchParams.get("target") ?? ""));
}
