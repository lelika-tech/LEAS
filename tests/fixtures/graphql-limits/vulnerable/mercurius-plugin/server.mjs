import Fastify from 'fastify';
import { registerGraphql } from './graphql.mjs';

const app = Fastify({ logger: true });
await registerGraphql(app, { graphiql: false });
await app.listen({ port: 3000, host: '0.0.0.0' });
