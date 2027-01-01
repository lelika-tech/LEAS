export function validate(req) {
  return /^(a+)+$/.test(req.body.code);
}
