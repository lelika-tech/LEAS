import type { CollectionConfig } from 'payload';

export const Comments: CollectionConfig = {
  slug: 'comments',
  fields: [
    { name: 'post', type: 'relationship', relationTo: 'posts', required: true },
    { name: 'body', type: 'textarea', required: true },
  ],
  hooks: {
    afterChange: [
      async ({ doc, req, operation }) => {
        if (operation !== 'create') return doc;
        const post = await req.payload.findByID({ collection: 'posts', id: doc.post, req, overrideAccess: true });
        await req.payload.update({
          collection: 'posts',
          id: post.id,
          data: { commentCount: (post.commentCount ?? 0) + 1 },
          overrideAccess: true,
          req,
        });
        return doc;
      },
    ],
  },
};
