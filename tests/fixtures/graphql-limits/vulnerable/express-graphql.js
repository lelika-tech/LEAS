const express = require('express');
const { graphqlHTTP } = require('express-graphql');
const { schema } = require('./schema');
const { authenticate } = require('./auth');

const app = express();

app.use(
  '/graphql',
  authenticate,
  graphqlHTTP((req) => ({
    schema,
    graphiql: process.env.NODE_ENV !== 'production',
    context: { user: req.user },
  })),
);

module.exports = app;
