import { NextResponse } from 'next/server';
import { isValidApiKey } from '../../../lib/auth';
import { enqueue } from '../../../lib/queue';

export async function POST(request: Request) {
  const key = request.headers.get('x-api-key');
  if (!isValidApiKey(key)) {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }
  const payload = await request.json();
  await enqueue('ingest', payload);
  return NextResponse.json({ accepted: true }, { status: 202 });
}
