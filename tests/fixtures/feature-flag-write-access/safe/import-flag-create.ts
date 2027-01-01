import type { CollectionConfig } from 'payload';

export const Products: CollectionConfig = {
  slug: 'products',
  access: {
    read: () => true,
    create: ({ req: { user } }) =>
      process.env.ENABLE_PRODUCT_IMPORT === 'true' && user?.role === 'admin',
    update: ({ req: { user } }) => user?.role === 'admin',
    delete: ({ req: { user } }) => user?.role === 'admin',
  },
  fields: [
    { name: 'title', type: 'text', required: true },
    { name: 'sku', type: 'text', unique: true },
    { name: 'price', type: 'number', min: 0 },
  ],
};
