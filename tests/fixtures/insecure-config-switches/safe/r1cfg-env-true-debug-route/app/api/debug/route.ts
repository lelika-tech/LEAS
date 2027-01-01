import { NextResponse } from 'next/server';
import { collectDiagnostics } from '@/lib/diagnostics';

export async function GET() {
  if (process.env.DIAGNOSTICS_ROUTE !== 'true') {
    return new NextResponse(null, { status: 404 });
  }
  return NextResponse.json(await collectDiagnostics(), { headers: { 'Cache-Control': 'no-store' } });
}
