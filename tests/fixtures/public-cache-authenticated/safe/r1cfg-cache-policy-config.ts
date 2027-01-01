// Central cache policy table; handlers pick an entry explicitly.
export const cachePolicies = {
  staticAsset: 'public, max-age=31536000, immutable',
  marketing: 'public, s-maxage=600, stale-while-revalidate=60',
  session: 'private, no-store',
  userData: 'private, no-cache',
} as const;

export type CachePolicy = keyof typeof cachePolicies;

export const sessionCookieName = 'sid';
