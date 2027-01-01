import { readFile } from 'node:fs/promises';

export async function publishBadge(badgePath: string, cdnUrl: string, token: string): Promise<void> {
  const body = await readFile(badgePath);
  const res = await fetch(`${cdnUrl}/badges/build.svg`, {
    method: 'PUT',
    headers: { 'Content-Type': 'image/svg+xml', Authorization: `Bearer ${token}` },
    body,
  });
  if (!res.ok) throw new Error(`upload failed: ${res.status}`);
}

export async function mirrorAsset(asset: { url: string; contentType: string }, target: string): Promise<void> {
  const source = await fetch(asset.url);
  await fetch(target, {
    method: 'PUT',
    headers: { 'Content-Type': asset.contentType },
    body: await source.arrayBuffer(),
  });
}
