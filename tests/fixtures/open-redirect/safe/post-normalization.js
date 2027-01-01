export function handle(req, res) {
  const target = new URL(req.query.returnTo, "https://example.test").pathname;
  if (target.startsWith("//") || target.startsWith("/\\")) return "/";
  res.setHeader("Location", target);
}
