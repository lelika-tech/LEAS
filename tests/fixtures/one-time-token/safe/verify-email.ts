
import { createHash, randomBytes } from 'crypto';
import type { PrismaClient } from '@prisma/client';

type Mailer = { send(to: string, subject: string, text: string): Promise<void> };

const TTL_MS = 24 * 60 * 60 * 1000;
const hash = (value: string) => createHash('sha256').update(value).digest('hex');

export class EmailVerificationService {
  constructor(private readonly prisma: PrismaClient, private readonly mailer: Mailer) {}

  async issue(userId: string, email: string) {
    const token = randomBytes(32).toString('base64url');
    await this.prisma.emailVerification.create({
      data: { userId, tokenHash: hash(token), expiresAt: new Date(Date.now() + TTL_MS) },
    });
    console.info('email verification issued', { userId });
    await this.mailer.send(email, 'Confirm your email', `${process.env.APP_URL}/verify?token=${token}`);
  }

  async confirm(token: string): Promise<boolean> {
    const rows = await this.prisma.$queryRaw<{ userId: string }[]>`
      DELETE FROM "EmailVerification"
       WHERE "tokenHash" = ${hash(token)} AND "expiresAt" > now()
   RETURNING "userId"`;
    if (rows.length !== 1) return false;
    await this.prisma.user.update({ where: { id: rows[0].userId }, data: { emailVerifiedAt: new Date() } });
    return true;
  }
}
