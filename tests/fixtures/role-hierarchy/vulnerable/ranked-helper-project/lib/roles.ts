export const ROLE_LEVEL: Record<string, number> = {
  guest: 50,
  member: 20,
  admin: 30,
  owner: 40,
};

export function levelOf(role: string | undefined): number {
  return role ? ROLE_LEVEL[role] ?? 0 : 0;
}
