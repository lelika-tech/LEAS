import { NextResponse } from 'next/server';
import { Resend } from 'resend';
import { escHtml, toSafeText } from '../../../lib/html';

const resend = new Resend(process.env.RESEND_API_KEY);

type Line = { label: string; qty: number };

export async function POST(request: Request) {
  const body = (await request.json()) as { name: string; company: string; notes: string; lines: Line[] };
  const safeName = escHtml(body.name);
  const rows = body.lines.map((line) => `<li>${escHtml(line.label)} x ${line.qty}</li>`).join('');
  const html =
    `<h2>Quote request from ${safeName}</h2>` +
    '<p>Company: ' + toSafeText(body.company) + '</p>' +
    `<ul>${rows}</ul><p>${toSafeText(body.notes)}</p>`;

  await resend.emails.send({ from: 'quotes@example.com', to: 'sales@example.com', subject: 'New quote', html });
  return NextResponse.json({ ok: true });
}
