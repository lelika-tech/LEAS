
import express from 'express';
import { pool } from './db.mjs';

export const productsRouter = express.Router();
const MAX_PER_PAGE = 100;

productsRouter.get('/products', async (req, res, next) => {
  try {
    const { page = '1', per_page: perPage = '25' } = req.query;
    const limit = Number.parseInt(perPage, 10);
    const pageNumber = Number.parseInt(page, 10);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_PER_PAGE || !(pageNumber >= 1)) {
      return res.status(400).json({ error: `per_page must be between 1 and ${MAX_PER_PAGE}` });
    }
    const { rows } = await pool.query(
      'SELECT id, name, price FROM products ORDER BY id LIMIT $1 OFFSET $2',
      [limit, (pageNumber - 1) * limit],
    );
    res.json({ items: rows, page: pageNumber });
  } catch (err) {
    next(err);
  }
});
