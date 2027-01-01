import { NextResponse } from 'next/server';
import { deepMerge } from '../../../utils/deepMerge';
import { getSession } from '../../../lib/session';
import { loadSettings, saveSettings } from '../../../lib/settings';

export async function PATCH(request: Request) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  const patch = await request.json();
  const current = await loadSettings(session.userId);
  const merged = deepMerge(current, patch);
  await saveSettings(session.userId, merged);
  return NextResponse.json(merged);
}
