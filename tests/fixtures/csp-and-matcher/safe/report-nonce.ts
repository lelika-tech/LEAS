
import type { NextApiRequest, NextApiResponse } from 'next';
import { randomBytes } from 'crypto';
import { getSession } from '@/lib/session';
import { renderReportHtml } from '@/lib/reports';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: 'Unauthorized' });

  const nonce = randomBytes(16).toString('base64');
  const html = await renderReportHtml(session.userId, String(req.query.month ?? ''), { nonce });
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:`,
  );
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  return res.status(200).send(html);
}
