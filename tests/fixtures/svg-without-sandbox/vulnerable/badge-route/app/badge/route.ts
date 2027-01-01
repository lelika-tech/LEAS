export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const label = searchParams.get('label') ?? 'build';
  const status = searchParams.get('status') ?? 'unknown';
  const width = 40 + (label.length + status.length) * 7;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20">
  <rect width="${width}" height="20" rx="3" fill="#555"/>
  <text x="6" y="14" fill="#fff" font-size="11">${label}: ${status}</text>
</svg>`;
  return new Response(svg, {
    headers: { 'Content-Type': 'image/svg+xml; charset=utf-8' },
  });
}
