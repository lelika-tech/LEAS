export function parse(userInput: string) {
  return /\d+(?:tag)?\d+X/.test(userInput);
}
