
'use server';

import { cookies } from 'next/headers';
import { getAuth } from 'firebase-admin/auth';
import { db } from '@/lib/db';

export async function linkCurrentFirebaseUser() {
  const sessionCookie = cookies().get('__session')?.value;
  if (!sessionCookie) {
    throw new Error('Not signed in');
  }
  const claims = await getAuth().verifySessionCookie(sessionCookie);
  if (!claims.email_verified) {
    throw new Error('Email not verified');
  }
  const user = await db.user.findUnique({ where: { email: claims.email } });
  if (!user) {
    return { linked: false };
  }
  await db.user.update({ where: { id: user.id }, data: { firebaseUid: claims.uid } });
  return { linked: true };
}
