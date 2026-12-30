import { NextResponse } from 'next/server';

export async function GET() {
  const items = [{ id: 1, title: 'First' }];
  return NextResponse.json(items, { headers: { 'Access-Control-Allow-Origin': 'https://app.example.org' } });
}
