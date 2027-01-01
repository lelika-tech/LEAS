type Role = 'viewer' | 'editor' | 'admin';

const ROLE_INHERITS: Record<Role, Role[]> = {
  admin: ['editor', 'viewer'],
  editor: ['viewer'],
  viewer: ['editor', 'admin'],
};

export function effectiveRoles(role: Role): Set<Role> {
  const seen = new Set<Role>([role]);
  const queue = [...ROLE_INHERITS[role]];
  while (queue.length) {
    const next = queue.shift() as Role;
    if (!seen.has(next)) {
      seen.add(next);
      queue.push(...ROLE_INHERITS[next]);
    }
  }
  return seen;
}

export function hasRole(userRole: Role, required: Role): boolean {
  return effectiveRoles(userRole).has(required);
}
