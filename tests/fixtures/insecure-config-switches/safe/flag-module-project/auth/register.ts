'use server';

import { db } from '@/lib/db';
import { hashPassword } from '@/lib/password';
import { sendVerificationEmail } from '@/lib/mailer';
import { flags } from '../config/flags';

export async function register(email: string, password: string) {
  if (!flags.allowSignups) throw new Error('Signups are closed');
  const user = await db.user.create({
    data: {
      email: email.toLowerCase(),
      passwordHash: await hashPassword(password),
      emailVerified: flags.skipEmailVerification ? new Date() : null,
    },
  });
  if (!flags.skipEmailVerification) {
    await sendVerificationEmail(user.id);
  }
  return { ok: true };
}
