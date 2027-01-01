import type { Access, CollectionConfig } from 'payload';

const isEditor = (role?: string) => role === 'editor' || role === 'admin';

const canEdit: Access = ({ req }) =>
  isEditor(req.user?.role) && process.env.CONTENT_FREEZE !== 'true';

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
