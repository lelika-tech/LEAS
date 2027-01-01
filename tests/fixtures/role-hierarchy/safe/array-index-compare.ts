export const ROLES = ['owner', 'admin', 'member', 'guest'] as const;
export type Role = (typeof ROLES)[number];

export class AccessPolicy {
  constructor(private readonly role: Role) {}

  atLeast(required: Role): boolean {
    const mine = ROLES.indexOf(this.role);
    const needed = ROLES.indexOf(required);
    if (mine === -1 || needed === -1) return false;
    return mine <= needed;
  }

  canManageBilling(): boolean {
    return this.atLeast('owner');
  }

  canInviteMembers(): boolean {
    return this.atLeast('admin');
  }
}
