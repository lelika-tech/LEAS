import type { CollectionConfig } from 'payload';

export const Members: CollectionConfig = {
  slug: 'members',
  auth: true,
  access: {
    read: ({ req: { user } }) => (user ? { id: { equals: user.id } } : false),
    update: ({ req: { user } }) => (user ? { id: { equals: user.id } } : false),
    create: ({ req: { user } }) => user?.role === 'admin',
    delete: ({ req: { user } }) => user?.role === 'admin',
  },
  fields: [
    {
      name: 'displayName',
      type: 'text',
      maxLength: 50,
      validate: (value: string | null | undefined) =>
        !value || !/[<>"']/.test(value) || 'Display name contains invalid characters',
    },
  ],
};
