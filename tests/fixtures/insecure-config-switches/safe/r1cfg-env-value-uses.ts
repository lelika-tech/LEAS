type Limits = { perMinute: number; burst: number };

const defaults: Limits = { perMinute: 60, burst: 10 };

export const limits: Limits = process.env.ALLOW_LIMITS_JSON
  ? { ...defaults, ...JSON.parse(process.env.ALLOW_LIMITS_JSON) }
  : defaults;

export const corsOrigins = (process.env.ALLOW_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

export const wildcardCors = corsOrigins.includes('*');

export const telemetryOff = process.env.DISABLE_TELEMETRY === 'false' ? false : true;

const debugMode = process.env.DEBUG_MODE;
export const verboseLogs = Boolean(debugMode && debugMode === 'verbose');

export function skipList(): string[] {
  return (process.env.SKIP_PATHS ?? '').split(':').filter(Boolean);
}
