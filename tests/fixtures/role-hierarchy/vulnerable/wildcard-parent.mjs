export const roleCatalog = {
  operations: { permissions: ['*'], inheritsFrom: [] },
  support: { permissions: ['tickets:read', 'tickets:reply'], inheritsFrom: ['operations'] },
  customer: { permissions: ['tickets:create'], inheritsFrom: [] },
};

export function allowed(role, permission) {
  const entry = roleCatalog[role];
  if (!entry) return false;
  if (entry.permissions.includes('*') || entry.permissions.includes(permission)) return true;
  return entry.inheritsFrom.some((parent) => allowed(parent, permission));
}
