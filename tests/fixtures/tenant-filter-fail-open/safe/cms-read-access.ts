import type { CollectionConfig } from 'payload';

export const Tickets: CollectionConfig = {
  slug: 'tickets',
  access: {
    read: ({ req: { user } }) => {
      if (!user) return false;
      return user.tenant ? { tenant: { equals: user.tenant } } : false;
    },
    create: ({ req: { user } }) => Boolean(user?.tenant),
    update: ({ req: { user } }) => user?.role === 'admin' && user.tenant ? { tenant: { equals: user.tenant } } : false,
    delete: ({ req: { user } }) => user?.role === 'admin' && user.tenant ? { tenant: { equals: user.tenant } } : false,
  },
  fields: [
    { name: 'subject', type: 'text', required: true },
    { name: 'tenant', type: 'relationship', relationTo: 'tenants', required: true },
  ],
};
