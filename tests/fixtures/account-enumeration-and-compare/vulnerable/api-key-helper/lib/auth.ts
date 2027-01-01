export function isValidApiKey(provided: string | null): boolean {
  const configured = process.env.SERVICE_API_KEY;
  if (!configured || !provided) return false;
  return provided === configured;
}
