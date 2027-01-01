
export function clientAddress(req) {
  const header = req.headers.forwarded;
  const match = header ? /for="?\[?([^\]";,]+)/i.exec(header) : null;
  return match ? match[1] : req.socket.remoteAddress;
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
