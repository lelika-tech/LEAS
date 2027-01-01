import { createYoga } from 'graphql-yoga';
import { schema } from '@/graphql/schema';
import { getViewer } from '@/lib/viewer';

const { handleRequest } = createYoga({
  schema,
  graphqlEndpoint: '/api/graphql',
  fetchAPI: { Response },
  batching: true,
  context: async ({ request }) => ({ viewer: await getViewer(request) }),
});

export { handleRequest as GET, handleRequest as POST };
