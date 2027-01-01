export function correlationMiddleware(req, res, next) {
  const requestId = req.get('x-request-id') || `${Date.now()}-${Math.floor(Math.random() * 1e9).toString(16)}`;
  req.requestId = requestId;
  res.set('x-request-id', requestId);
  next();
}
