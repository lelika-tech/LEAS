import type { CollectionConfig } from 'payload';
import { anyImage, servedFileHeaders } from '../lib/upload-presets';

export const Uploads: CollectionConfig = {
  slug: 'uploads',
  upload: {
    staticDir: 'uploads',
    mimeTypes: anyImage,
    modifyResponseHeaders: ({ headers }) => servedFileHeaders(headers),
  },
  fields: [],
};
