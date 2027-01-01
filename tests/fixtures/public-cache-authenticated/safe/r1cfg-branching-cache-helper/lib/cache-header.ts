type Viewer = { id: string } | null;

export function cacheHeaderFor(viewer: Viewer, ttl: number): string {
  if (viewer) {
    return 'private, no-store';
  }
  return `public, max-age=${ttl}, s-maxage=${ttl}`;
}
