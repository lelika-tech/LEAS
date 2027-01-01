const NAME_RE = /^.{1,40}$/u;

export function isValidName(value: string): boolean {
  return NAME_RE.test(value);
}
