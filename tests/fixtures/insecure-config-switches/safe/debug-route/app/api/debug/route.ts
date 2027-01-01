import { notFound } from 'next/navigation';
import { NextResponse } from 'next/server';

export async function GET() {
  if (process.env.NODE_ENV !== 'development') {
    notFound();
  }
  return NextResponse.json(
    { uptime: process.uptime(), memory: process.memoryUsage().rss },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
