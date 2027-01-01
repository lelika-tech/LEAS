export function parse(userInput: string) {
  return /[a-z]+(?:-)?[a-f]+!/.test(userInput);
}
