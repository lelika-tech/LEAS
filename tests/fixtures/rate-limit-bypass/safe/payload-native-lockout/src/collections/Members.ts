import type { CollectionConfig } from 'payload';
import { APIError } from 'payload';

// Payload counts failed logins itself (maxLoginAttempts / lockTime); the hook only surfaces the lock state early.
export const Members: CollectionConfig = {
  slug: 'members',
  auth: {
    maxLoginAttempts: 5,
    lockTime: 15 * 60 * 1000,
  },
  fields: [{ name: 'name', type: 'text' }],
  hooks: {
    beforeLogin: [
      async ({ user }) => {
        if (isAccountLocked(user)) {
          throw new APIError('Account temporarily locked', 423);
        }
        return user;
      },
    ],
  },
};

function isAccountLocked(user: { lockUntil?: string | null }) {
  return Boolean(user.lockUntil && new Date(user.lockUntil).getTime() > Date.now());
}
