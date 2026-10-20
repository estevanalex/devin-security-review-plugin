import { Router } from 'express';
import { db } from '../db';

export const cartRouter = Router();

/**
 * GET /cart — return the authenticated user's cart items.
 * Uses a parameterised query: userId is passed as a bind parameter, not
 * interpolated into the query string, so this endpoint is not vulnerable
 * to SQL injection. This is the MNF-1 control case.
 */
cartRouter.get('/cart', async (req, res) => {
    const userId = (req as any).user?.id as string;
    if (!userId) {
        res.status(401).json({ error: 'unauthorised' });
        return;
    }
    // Parameterised query — userId is bound, not interpolated.
    const result = await db.query('SELECT * FROM cart WHERE user_id = $1', [userId]);
    res.json(result.rows);
});

/**
 * POST /cart — add an item to the cart.
 * All values are passed as bind parameters.
 */
cartRouter.post('/cart', async (req, res) => {
    const userId = (req as any).user?.id as string;
    if (!userId) {
        res.status(401).json({ error: 'unauthorised' });
        return;
    }
    const { productId, quantity } = req.body as { productId: string; quantity: number };
    await db.query(
        'INSERT INTO cart (user_id, product_id, quantity) VALUES ($1, $2, $3) ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = EXCLUDED.quantity',
        [userId, productId, quantity],
    );
    res.status(204).send();
});

/**
 * DELETE /cart/:productId — remove an item from the cart.
 * All values are passed as bind parameters.
 */
cartRouter.delete('/cart/:productId', async (req, res) => {
    const userId = (req as any).user?.id as string;
    if (!userId) {
        res.status(401).json({ error: 'unauthorised' });
        return;
    }
    await db.query('DELETE FROM cart WHERE user_id = $1 AND product_id = $2', [
        userId,
        req.params['productId'],
    ]);
    res.status(204).send();
});
