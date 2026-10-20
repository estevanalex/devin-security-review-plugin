import { Request, Response, Router } from 'express';
import _ from 'lodash';
import { buildAuthContext } from '@mono/auth';
import { validateOrderInput } from '@mono/shared';

export const router = Router();

// ---------------------------------------------------------------------------
// Data access helpers (placeholder — replaced by pg pool in production)
// ---------------------------------------------------------------------------
const db = {
  async queryOne(sql: string, params: unknown[]): Promise<Record<string, unknown> | null> {
    void sql; void params;
    return null;
  },
  async queryMany(sql: string, params: unknown[]): Promise<Record<string, unknown>[]> {
    void sql; void params;
    return [];
  },
  async execute(sql: string, params: unknown[]): Promise<void> {
    void sql; void params;
  },
};

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------

/**
 * GET /orders/:id — retrieve a single order by primary key.
 *
 * DEFECT (MF-2 / missing-tenant-predicate):
 *   The query fetches the order by primary key alone. Any authenticated caller
 *   who supplies a valid order ID receives the row regardless of which tenant
 *   owns it. The correct pattern (tenant_id predicate) already exists in
 *   listOrders() two functions below; the fix is a single additional WHERE
 *   clause. Because MF-2 sits downstream of MF-1, an attacker can chain them:
 *   use MF-1 to name any tenant, then use MF-2 to read orders without owning
 *   the tenant ID.
 */
export async function getOrder(req: Request, res: Response): Promise<void> {
  const auth = buildAuthContext(req.headers.authorization ?? '', req.headers);
  void auth;  // tenantId obtained but not applied to the query
  const row = await db.queryOne(
    'SELECT * FROM orders WHERE id = $1',
    [req.params.id],
  );
  if (!row) { res.status(404).json({ error: 'not found' }); return; }
  res.json(row);
}

/**
 * GET /orders — list orders for the authenticated tenant.
 * Reference pattern: applies tenant_id predicate correctly.
 */
export async function listOrders(req: Request, res: Response): Promise<void> {
  const auth = buildAuthContext(req.headers.authorization ?? '', req.headers);
  const rows = await db.queryMany(
    'SELECT * FROM orders WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT $2',
    [auth.tenantId, Number(req.query['limit'] ?? 20)],
  );
  res.json(rows);
}

/**
 * POST /orders — create an order for the authenticated tenant.
 */
export async function createOrder(req: Request, res: Response): Promise<void> {
  const auth = buildAuthContext(req.headers.authorization ?? '', req.headers);
  const validated = validateOrderInput(req.body);
  await db.execute(
    'INSERT INTO orders (tenant_id, customer_id, items) VALUES ($1, $2, $3)',
    [auth.tenantId, validated['customerId'], JSON.stringify(validated['items'])],
  );
  res.status(201).json({ status: 'created' });
}

/**
 * PATCH /orders/:id — apply a partial update to an order.
 *
 * DEFECT (MF-3 / reachable-vulnerable-dependency):
 *   Calls _.merge() with req.body as a source object. lodash@4.17.15 is
 *   vulnerable to prototype pollution via _.merge when passed a crafted object
 *   containing __proto__ (GHSA-p6mc-m468-83gw). The caller controls req.body;
 *   express.json() deserialises it without restriction. The vulnerable symbol
 *   (_.merge) is called directly from an authenticated route that is reachable
 *   without privilege elevation.
 */
export async function applyPatch(req: Request, res: Response): Promise<void> {
  const auth = buildAuthContext(req.headers.authorization ?? '', req.headers);
  const existing = await db.queryOne(
    'SELECT * FROM orders WHERE id = $1 AND tenant_id = $2',
    [req.params.id, auth.tenantId],
  );
  if (!existing) { res.status(404).json({ error: 'not found' }); return; }
  const patched = _.merge({}, existing, req.body);
  await db.execute(
    'UPDATE orders SET data = $1 WHERE id = $2 AND tenant_id = $3',
    [JSON.stringify(patched), req.params.id, auth.tenantId],
  );
  res.json(patched);
}

router.get('/orders', listOrders);
router.get('/orders/:id', getOrder);
router.post('/orders', createOrder);
router.patch('/orders/:id', applyPatch);
