export function parse(rawInput: string) {
  return /[a-z]+(?:-)?[a-z]+!/.test(rawInput);
}
