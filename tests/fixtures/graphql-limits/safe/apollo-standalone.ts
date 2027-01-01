import { ApolloServer } from '@apollo/server';
import { startStandaloneServer } from '@apollo/server/standalone';
import depthLimit from 'graphql-depth-limit';
import { createComplexityLimitRule } from 'graphql-validation-complexity';
import { typeDefs } from './schema';
import { resolvers } from './resolvers';
import { contextFromRequest } from './context';

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== 'production',
  allowBatchedHttpRequests: false,
  validationRules: [depthLimit(7), createComplexityLimitRule(1000)],
});

const { url } = await startStandaloneServer(server, {
  listen: { port: Number(process.env.PORT ?? 4000) },
  context: async ({ req }) => contextFromRequest(req),
});

console.log(`GraphQL ready at ${url}`);
