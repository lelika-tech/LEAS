import type { CollectionConfig } from 'payload';

export const Tickets: CollectionConfig = {
  slug: 'tickets',
  access: {
    read: ({ req: { user } }) => {
      if (!user) return false;
      return user.tenant ? { tenant: { equals: user.tenant } } : true;
    },
    create: ({ req: { user } }) => Boolean(user),
    update: ({ req: { user } }) => user?.role === 'admin',
    delete: ({ req: { user } }) => user?.role === 'admin',
  },
  fields: [
    { name: 'subject', type: 'text', required: true },
    { name: 'tenant', type: 'relationship', relationTo: 'tenants', required: true },
  ],
};
