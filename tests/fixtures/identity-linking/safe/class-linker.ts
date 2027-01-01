
import type { Auth } from 'firebase-admin/auth';
import type { PrismaClient } from '@prisma/client';

export class FirebaseIdentityService {
  constructor(private readonly auth: Auth, private readonly db: PrismaClient) {}

  async linkFromSessionCookie(sessionCookie: string) {
    const claims = await this.auth.verifySessionCookie(sessionCookie, true);
    if (claims.email_verified === true && claims.email) {
      const user = await this.db.user.findUnique({ where: { email: claims.email } });
      if (user) {
        await this.db.user.update({ where: { id: user.id }, data: { firebaseUid: claims.uid } });
        return { linked: true };
      }
      return { linked: false };
    }
    throw new Error('Email not verified');
  }
}
