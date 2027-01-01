
import { NextRequest, NextResponse } from 'next/server';
import { Resend } from 'resend';

const resend = new Resend(process.env.RESEND_API_KEY);

export async function POST(request: NextRequest) {
  const { name, email, message } = await request.json();
  if (!name || !email || !message) {
    return NextResponse.json({ error: 'All fields are required' }, { status: 400 });
  }

  await resend.emails.send({
    from: 'Website <noreply@example.com>',
    to: 'support@example.com',
    replyTo: String(email),
    subject: 'New contact request',
    html: `<h2>New message</h2>
      <p><strong>From:</strong> ${name} (${email})</p>
      <p>${message}</p>`,
  });

  return NextResponse.json({ ok: true });
}
