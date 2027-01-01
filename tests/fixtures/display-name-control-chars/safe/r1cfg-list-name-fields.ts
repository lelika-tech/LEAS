import { z } from 'zod';
import type { CollectionConfig } from 'payload';

export const wishlistSchema = z.object({
  name: z.string().trim().min(1).max(60),
  isPublic: z.boolean().default(false),
});

export const folderSchema = z.object({
  name: z.string().min(1).max(120),
  parentId: z.string().uuid().nullable(),
});

export const Products: CollectionConfig = {
  slug: 'products',
  fields: [
    { name: 'name', type: 'text', required: true, maxLength: 120 },
    { name: 'sku', type: 'text' },
  ],
};
