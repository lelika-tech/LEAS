export const flagOn = (n: string): boolean => Boolean(process.env[n]);

export function envString(n: string, fallback = ''): string {
  return process.env[n] ?? fallback;
}
