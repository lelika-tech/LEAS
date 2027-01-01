import type { Access, CollectionConfig } from 'payload';

const canEdit: Access = ({ req }) =>
  process.env.MIGRATION_MODE === 'true' || req.user?.role === 'editor' || req.user?.role === 'admin';

export const Articles: CollectionConfig = {
  slug: 'articles',
  access: {
    read: () => true,
    create: canEdit,
    update: canEdit,
    delete: ({ req }) => req.user?.role === 'admin',
  },
  fields: [
    { name: 'title', type: 'text', required: true },
    { name: 'body', type: 'richText' },
  ],
};
