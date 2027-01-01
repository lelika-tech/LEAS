const express = require('express');
const { graphqlHTTP } = require('express-graphql');
const depthLimit = require('graphql-depth-limit');
const { schema } = require('./schema');
const { authenticate } = require('./auth');

const app = express();

app.use(
  '/graphql',
  authenticate,
  graphqlHTTP((req) => ({
    schema,
    graphiql: process.env.NODE_ENV !== 'production',
    validationRules: [depthLimit(5)],
    context: { user: req.user },
  })),
);

module.exports = app;
