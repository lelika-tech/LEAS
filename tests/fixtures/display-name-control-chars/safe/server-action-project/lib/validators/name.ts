const NAME_RE = /^[\p{L}\p{M}][\p{L}\p{M} '-]{0,39}$/u;

export function isValidName(value: string): boolean {
  return NAME_RE.test(value);
}
