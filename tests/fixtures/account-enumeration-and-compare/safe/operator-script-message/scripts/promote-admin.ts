import { prisma } from '../lib/prisma';

async function main() {
  const email = process.argv[2];
  if (!email) throw new Error('usage: promote-admin <email>');
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) {
    throw new Error(`No user found with email ${email}`);
  }
  await prisma.user.update({ where: { id: user.id }, data: { role: 'ADMIN' } });
  console.log(`promoted ${email}`);
}

main().finally(() => prisma.$disconnect());
