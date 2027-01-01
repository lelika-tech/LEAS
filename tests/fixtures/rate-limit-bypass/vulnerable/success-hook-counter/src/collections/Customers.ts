import type { CollectionConfig } from 'payload';
import { APIError } from 'payload';
import { isLocked, recordAttempt } from '../lib/lockout';

export const Customers: CollectionConfig = {
  slug: 'customers',
  auth: { tokenExpiration: 7200 },
  fields: [{ name: 'company', type: 'text' }],
  hooks: {
    beforeLogin: [
      async ({ user }) => {
        if (await isLocked(user.email)) {
          throw new APIError('Account temporarily locked', 429);
        }
        return user;
      },
    ],
    afterLogin: [
      async ({ user }) => {
        await recordAttempt(user.email);
      },
    ],
  },
};
