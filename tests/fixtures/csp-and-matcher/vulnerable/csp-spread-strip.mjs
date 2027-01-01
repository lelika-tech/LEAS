import { randomBytes } from 'node:crypto';

const base = {
  defaultSrc: ["'self'"],
  styleSrc: ["'self'"],
};

export function buildHeader(route) {
  const nonce = randomBytes(16).toString('base64');
  let scriptSrc = ["'self'", `'nonce-${nonce}'`];
  if (route.kind === 'marketing') {
    scriptSrc = [...scriptSrc.filter((s) => !s.includes('nonce')), "'unsafe-inline'"];
  }
  const all = { ...base, scriptSrc };
  return {
    nonce,
    value: Object.entries(all)
      .map(([k, v]) => `${k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase())} ${v.join(' ')}`)
      .join('; '),
  };
}
