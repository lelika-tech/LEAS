import { getPayload } from 'payload';
import config from '../payload.config';

const CATEGORIES = ['News', 'Guides', 'Releases'];

async function seed() {
  const payload = await getPayload({ config });
  for (const title of CATEGORIES) {
    const existing = await payload.find({
      collection: 'categories',
      where: { title: { equals: title } },
      limit: 1,
      overrideAccess: true,
    });
    if (existing.totalDocs === 0) {
      await payload.create({ collection: 'categories', data: { title }, overrideAccess: true });
    }
  }
  process.exit(0);
}

seed().catch((err) => {
  console.error(err);
  process.exit(1);
});
