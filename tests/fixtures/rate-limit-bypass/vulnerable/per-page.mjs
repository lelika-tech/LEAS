
import express from 'express';
import { pool } from './db.mjs';

export const productsRouter = express.Router();

productsRouter.get('/products', async (req, res, next) => {
  try {
    const { page = '1', per_page: perPage = '25' } = req.query;
    const limit = Number.parseInt(perPage, 10);
    const offset = (Number.parseInt(page, 10) - 1) * limit;
    const { rows } = await pool.query(
      'SELECT id, name, price FROM products ORDER BY id LIMIT $1 OFFSET $2',
      [limit, offset],
    );
    res.json({ items: rows, page: Number(page) });
  } catch (err) {
    next(err);
  }
});
