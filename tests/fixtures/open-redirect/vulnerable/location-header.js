export function handle(req, res) {
  const target = new URL(req.query.returnTo, "https://example.test").pathname;
  res.setHeader("Location", target);
}
