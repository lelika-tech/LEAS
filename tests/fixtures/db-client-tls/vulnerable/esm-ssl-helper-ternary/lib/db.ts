import mysql from 'mysql2/promise';
import { databaseTls } from './tls';

export const pool = mysql.createPool({
  uri: process.env.DATABASE_URL,
  connectionLimit: 10,
  ssl: databaseTls(),
});
