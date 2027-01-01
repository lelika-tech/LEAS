
import { createHash, randomBytes } from 'crypto';
import type { PrismaClient } from '@prisma/client';

type Mailer = { send(to: string, subject: string, text: string): Promise<void> };

const hash = (value: string) => createHash('sha256').update(value).digest('hex');

export class EmailVerificationService {
  constructor(private readonly prisma: PrismaClient, private readonly mailer: Mailer) {}

  issue(userId: string, email: string) {
    const token = randomBytes(32).toString('base64url');
    return this.prisma.emailVerification
      .create({ data: { userId, tokenHash: hash(token) } })
      .then(() =>
        this.mailer.send(email, 'Confirm your email', `${process.env.APP_URL}/verify?token=${token}`),
      );
  }

  confirm(token: string): Promise<boolean> {
    return this.prisma.emailVerification
      .delete({ where: { tokenHash: hash(token) } })
      .then((record) =>
        this.prisma.user.update({ where: { id: record.userId }, data: { emailVerifiedAt: new Date() } }),
      )
      .then(() => true)
      .catch(() => false);
  }
}
