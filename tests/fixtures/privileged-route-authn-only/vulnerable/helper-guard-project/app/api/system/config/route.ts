import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { requireUser } from '../../../../lib/guard';

export async function PUT(request: Request) {
  const actor = await requireUser();
  const body = await request.json();
  const updated = await db.systemSetting.update({
    where: { key: String(body.key) },
    data: { value: String(body.value), updatedBy: actor.id },
  });
  return NextResponse.json(updated);
}
