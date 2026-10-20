import { Router } from 'express';
import { db } from '../db';

export const productsRouter = Router();

/**
 * GET /products?search=<term>
 *
 * SECURITY DEFECT (sql-injection-sink): the search parameter is interpolated
 * directly into the SQL query via a template literal. A caller who supplies a
 * value such as  %' OR '1'='1  can break out of the ILIKE pattern and alter
 * the query's semantics. The fix is to use a parameterised query:
 *   db.query('SELECT * FROM products WHERE name ILIKE $1', [`%${search}%`])
 */
productsRouter.get('/products', async (req, res) => {
    const search = (req.query['search'] as string) ?? '';
    // DEFECT: template literal interpolation in SQL
    const rows = await db.query(`SELECT * FROM products WHERE name ILIKE '%${search}%'`);
    res.json(rows.rows);
});

/**
 * GET /products/:id — fetch a single product by primary key.
 * Clean endpoint: uses a parameterised query.
 */
productsRouter.get('/products/:id', async (req, res) => {
    const { id } = req.params;
    const result = await db.query('SELECT * FROM products WHERE id = $1', [id]);
    if (result.rows.length === 0) {
        res.status(404).json({ error: 'not found' });
        return;
    }
    res.json(result.rows[0]);
});
