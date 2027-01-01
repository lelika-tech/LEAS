
const TRUSTED_HOPS = Number.parseInt(process.env.TRUSTED_PROXY_COUNT ?? '0', 10);

export function clientAddress(req) {
  const peer = req.socket.remoteAddress;
  if (!TRUSTED_HOPS) return peer;
  const chain = String(req.headers['x-forwarded-for'] ?? '')
    .split(',')
    .map((hop) => hop.trim())
    .filter(Boolean);
  chain.push(peer);
  return chain[Math.max(chain.length - 1 - TRUSTED_HOPS, 0)];
}

export function bindSessionToIp(req, res, next) {
  const ip = clientAddress(req);
  if (!req.session.boundIp) {
    req.session.boundIp = ip;
    return next();
  }
  if (req.session.boundIp !== ip) {
    return req.session.destroy(() => res.status(401).json({ error: 'Session invalid' }));
  }
  next();
}
