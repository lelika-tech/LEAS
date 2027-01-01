export function forward(req, res) {
  const target = decodeURIComponent(req.body.go);
  if (target.startsWith("//")) return "/";
  res.set("Location", target);
}
