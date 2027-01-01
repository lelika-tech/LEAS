import { createYoga } from 'graphql-yoga';
import { schema } from '@/graphql/schema';
import { getViewer } from '@/lib/viewer';
import { limitPlugins } from '../../../lib/graphql-armor';

const { handleRequest } = createYoga({
  schema,
  graphqlEndpoint: '/api/graphql',
  fetchAPI: { Response },
  batching: false,
  plugins: limitPlugins(8),
  context: async ({ request }) => ({ viewer: await getViewer(request) }),
});

export { handleRequest as GET, handleRequest as POST };
