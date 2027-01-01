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
    afterError: [
      async ({ req, error }) => {
        const email = typeof req.data?.email === 'string' ? req.data.email : null;
        if (email && error.name === 'AuthenticationError') {
          await recordAttempt(email);
        }
      },
    ],
  },
};
