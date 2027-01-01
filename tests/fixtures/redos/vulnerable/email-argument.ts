export function accept(emailText: string) {
  return /^(x*)+Y$/.test(emailText);
}
