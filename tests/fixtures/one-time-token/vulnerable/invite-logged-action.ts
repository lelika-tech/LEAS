
'use server';

import { createHash, randomBytes } from 'crypto';
import { db } from '@/lib/db';
import { requireUser } from '@/lib/auth';
import { sendInviteEmail } from '@/lib/mail';

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export async function createInvite(formData: FormData) {
  const user = await requireUser();
  const email = String(formData.get('email') ?? '').trim().toLowerCase();
  const token = randomBytes(24).toString('base64url');

  await db.invite.create({
    data: {
      email,
      orgId: user.orgId,
      tokenHash: createHash('sha256').update(token).digest('hex'),
      expiresAt: new Date(Date.now() + INVITE_TTL_MS),
    },
  });
  console.debug('invite created', { email, orgId: user.orgId, token });

  await sendInviteEmail(email, token);
  return { ok: true };
}
