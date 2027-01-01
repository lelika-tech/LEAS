import mercurius from 'mercurius';
import { schema, resolvers } from './schema.mjs';

export async function registerGraphql(app, options) {
  await app.register(mercurius, {
    schema,
    resolvers,
    graphiql: options.graphiql,
    queryDepth: 7,
    allowBatchedQueries: false,
    context: (request) => ({ user: request.user }),
  });
}
