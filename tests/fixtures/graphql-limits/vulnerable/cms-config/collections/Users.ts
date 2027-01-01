import type { CollectionConfig } from 'payload';

export const Users: CollectionConfig = {
  slug: 'users',
  auth: true,
  access: {
    read: ({ req: { user } }) => (user ? { id: { equals: user.id } } : false),
    create: ({ req: { user } }) => user?.role === 'admin',
    update: ({ req: { user } }) => (user ? { id: { equals: user.id } } : false),
    delete: ({ req: { user } }) => user?.role === 'admin',
  },
  fields: [{ name: 'role', type: 'select', options: ['admin', 'member'], defaultValue: 'member' }],
};
