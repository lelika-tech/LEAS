import { PrismaClient } from '@prisma/client';
import { hash } from 'bcryptjs';

// Local seeding helper, run manually against a development database.
const prisma = new PrismaClient();
const password = process.env.SEED_ADMIN_PASSWORD || 'local-admin-password';

async function main() {
  await prisma.user.upsert({
    where: { email: 'admin@localhost' },
    update: {},
    create: { email: 'admin@localhost', passwordHash: await hash(password, 12), role: 'admin' },
  });
}

main().finally(() => prisma.$disconnect());
