export function match(req) {
  return /^[a-z]{1,5}[0-9]{1,5}$/.exec(req.query.label);
}
