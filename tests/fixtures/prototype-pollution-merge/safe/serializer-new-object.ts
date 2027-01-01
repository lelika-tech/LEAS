type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function toPlain(value: unknown): Json {
  if (value === null || typeof value !== 'object') {
    return (value ?? null) as Json;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toPlain(item));
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  const out: { [key: string]: Json } = {};
  for (const key of Object.keys(value)) {
    out[key] = toPlain((value as Record<string, unknown>)[key]);
  }
  return out;
}

export function serializeDocument(doc: Record<string, unknown>): string {
  return JSON.stringify(toPlain(doc));
}
