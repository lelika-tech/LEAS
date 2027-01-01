import { NextResponse } from 'next/server';
import { Resend } from 'resend';
import { tidy } from '../../../lib/html';

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(request: Request) {
  const body = (await request.json()) as { name: string; notes: string };
  const cleanName = tidy(body.name);
  const html = `<h2>Quote request from ${cleanName}</h2><p>${body.notes}</p>`;

  await resend.emails.send({ from: 'quotes@example.com', to: 'sales@example.com', subject: 'New quote', html });
  return NextResponse.json({ ok: true });
}
