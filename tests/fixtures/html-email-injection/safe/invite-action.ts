
'use server';

import he from 'he';
import nodemailer from 'nodemailer';
import { requireUser } from '@/lib/auth';
import { db } from '@/lib/db';

const transport = nodemailer.createTransport(process.env.SMTP_URL);

export async function sendTeamInvite(formData: FormData) {
  const user = await requireUser();
  const org = await db.organization.findUniqueOrThrow({ where: { id: user.orgId } });
  const recipient = String(formData.get('email') ?? '');
  const note = String(formData.get('note') ?? '');

  const html = `
    <p>${he.encode(user.displayName)} invited you to join <b>${he.encode(org.name)}</b>.</p>
    ${note ? `<blockquote>${he.encode(note)}</blockquote>` : ''}
    <p><a href="${process.env.APP_URL}/join">Accept invitation</a></p>`;

  await transport.sendMail({
    from: 'Team <noreply@example.com>',
    to: recipient,
    subject: `${org.name} invitation`,
    html,
  });
  return { sent: true };
}
