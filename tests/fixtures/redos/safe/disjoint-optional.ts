export function parse(rawInput: string) {
  return /^\d+(?:-)?[a-z]+!$/.test(rawInput);
}
