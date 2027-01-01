export function parse(userInput: string) {
  return /^\s*:\s*END$/.test(userInput);
}
