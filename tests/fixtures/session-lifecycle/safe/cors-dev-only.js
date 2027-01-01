
const express = require('express');
const cors = require('cors');

const app = express();

const allowedOrigins = ['https://app.example.com'];
if (process.env.NODE_ENV === 'development') {
  allowedOrigins.push('http://localhost:3000');
}

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error('Origin not allowed'));
    },
    credentials: true,
  }),
);

app.use('/api', require('./routes/api'));

module.exports = app;
