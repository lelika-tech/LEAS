export function enabled(name) {
  const value = (process.env[name] ?? '').trim().toLowerCase();
  return value === 'true' || value === '1';
}
