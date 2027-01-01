import { NextResponse } from 'next/server';
import { getFileRecord, readObject } from '@/lib/storage';

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const file = await getFileRecord(id);
  if (!file) return NextResponse.json({ error: 'not found' }, { status: 404 });
  const body = await readObject(file.storageKey);
  return new Response(body, {
    headers: {
      'Content-Type': file.mimeType,
      'Content-Disposition': `inline; filename="${encodeURIComponent(file.name)}"`,
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
