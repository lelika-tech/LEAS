import type { CollectionConfig } from 'payload';
import { seedingEnabled } from '../lib/flags';

const isAdmin = ({ req }: { req: { user?: { role?: string } | null } }) => req.user?.role === 'admin';

export const Categories: CollectionConfig = {
  slug: 'categories',
  access: {
    read: () => true,
    create: ({ req }) => seedingEnabled || isAdmin({ req }),
    update: isAdmin,
    delete: () => seedingEnabled,
  },
  fields: [{ name: 'name', type: 'text', required: true }],
};
