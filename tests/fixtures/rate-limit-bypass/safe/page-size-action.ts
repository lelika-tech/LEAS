
'use server';

import { z } from 'zod';
import { prisma } from '@/lib/prisma';
import { requireUser } from '@/lib/auth';

const querySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
});

export async function listInvoices(input: { page?: number; pageSize?: number }) {
  const user = await requireUser();
  const { page, pageSize } = querySchema.parse(input);

  return prisma.invoice.findMany({
    where: { accountId: user.accountId },
    orderBy: { issuedAt: 'desc' },
    take: pageSize,
    skip: (page - 1) * pageSize,
  });
}
