export function extract(text: string) {
  return /\s*(?:ref)?\s*[.:]?\s*[0-9]+!/.exec(text);
}
