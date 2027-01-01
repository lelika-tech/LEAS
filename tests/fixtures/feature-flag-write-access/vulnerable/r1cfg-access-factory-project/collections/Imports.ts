import type { CollectionConfig } from 'payload';
import { envOpens, signedIn } from '../access/gates';

export const Imports: CollectionConfig = {
  slug: 'imports',
  access: {
    read: signedIn,
    create: envOpens('ALLOW_BULK_IMPORT'),
    update: envOpens('ALLOW_BULK_IMPORT'),
  },
  fields: [
    { name: 'source', type: 'text', required: true },
    { name: 'rows', type: 'json' },
  ],
};
