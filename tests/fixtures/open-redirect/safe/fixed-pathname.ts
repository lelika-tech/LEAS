export function GET() {
  const parsed = new URL("https://example.test/home");
  return Response.redirect(parsed.pathname);
}
