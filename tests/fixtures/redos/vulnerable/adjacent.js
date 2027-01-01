export function find(req) {
  return /^\s*\s*X$/.exec(req.query.label);
}
