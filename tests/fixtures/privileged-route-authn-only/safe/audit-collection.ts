import type { Access, CollectionConfig } from 'payload';

const adminsOnly: Access = ({ req: { user } }) => user?.role === 'admin';

export const AuditLogs: CollectionConfig = {
  slug: 'audit-logs',
  admin: { useAsTitle: 'action' },
  access: {
    read: adminsOnly,
    create: () => false,
    update: () => false,
    delete: adminsOnly,
  },
  fields: [
    { name: 'action', type: 'text', required: true },
    { name: 'actor', type: 'relationship', relationTo: 'users' },
    { name: 'details', type: 'json' },
  ],
};
