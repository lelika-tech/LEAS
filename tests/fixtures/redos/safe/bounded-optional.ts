export function parse(userInput: string) {
  return /^[a-z]{1,20}(?:-)?[a-z]{1,20}!$/.test(userInput);
}
