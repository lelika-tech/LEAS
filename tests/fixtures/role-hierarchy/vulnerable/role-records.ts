export interface RoleDef {
  id: string;
  parents: string[];
  permissions: string[];
}

export const ROLE_DEFS: RoleDef[] = [
  { id: 'admin', parents: ['editor'], permissions: ['users:manage', 'billing:manage'] },
  { id: 'editor', parents: ['viewer'], permissions: ['posts:write'] },
  { id: 'viewer', parents: ['admin'], permissions: ['posts:read'] },
];

export function permissionsOf(role: string, seen = new Set<string>()): Set<string> {
  const def = ROLE_DEFS.find((r) => r.id === role);
  if (!def || seen.has(role)) return new Set();
  seen.add(role);
  const result = new Set(def.permissions);
  for (const parent of def.parents) {
    for (const p of permissionsOf(parent, seen)) result.add(p);
  }
  return result;
}
