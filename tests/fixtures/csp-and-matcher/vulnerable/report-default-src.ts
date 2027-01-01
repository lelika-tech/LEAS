
import type { NextApiRequest, NextApiResponse } from 'next';
import { getSession } from '@/lib/session';
import { renderReportHtml } from '@/lib/reports';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const html = await renderReportHtml(session.userId, String(req.query.month ?? ''));
  res.setHeader('Content-Security-Policy', "default-src 'self' 'unsafe-inline'; img-src 'self' data:");
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  return res.status(200).send(html);
}
