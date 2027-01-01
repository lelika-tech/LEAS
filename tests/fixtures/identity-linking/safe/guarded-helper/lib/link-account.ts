
import { prisma } from './prisma';

export async function linkByEmail(email: string, provider: string, subject: string) {
  const user = await prisma.user.upsert({
    where: { email: email.toLowerCase() },
    update: {},
    create: { email: email.toLowerCase() },
  });
  await prisma.account.upsert({
    where: { provider_subject: { provider, subject } },
    update: { userId: user.id },
    create: { provider, subject, userId: user.id },
  });
  return user;
}
