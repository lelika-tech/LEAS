import type { CollectionConfig } from 'payload';
import { imageMimeTypes } from '../lib/upload-presets';

export const Media: CollectionConfig = {
  slug: 'media',
  access: { read: () => true },
  upload: {
    staticDir: 'media',
    mimeTypes: imageMimeTypes,
    imageSizes: [{ name: 'thumbnail', width: 400, height: 300 }],
  },
  fields: [{ name: 'alt', type: 'text', required: true }],
};
