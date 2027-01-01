const escapeXml = (value: string) =>
  value.replace(/[<>&"']/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' })[c]!);

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const label = escapeXml((searchParams.get('label') ?? 'build').slice(0, 32));
  const status = escapeXml((searchParams.get('status') ?? 'unknown').slice(0, 32));
  const width = 40 + (label.length + status.length) * 7;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20">
  <rect width="${width}" height="20" rx="3" fill="#555"/>
  <text x="6" y="14" fill="#fff" font-size="11">${label}: ${status}</text>
</svg>`;
  return new Response(svg, {
    headers: {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; sandbox",
    },
  });
}
