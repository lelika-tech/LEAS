
const bannedIps = new Set(
  (process.env.BANNED_IPS || '')
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean),
);

function banList(req, res, next) {
  const ip = req.headers['x-real-ip'] || req.socket.remoteAddress;
  if (bannedIps.has(ip)) {
    return res.status(403).send('Forbidden');
  }
  req.clientIp = ip;
  next();
}

module.exports = { banList };
