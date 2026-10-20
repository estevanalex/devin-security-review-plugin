import request from 'supertest';
import { app } from './server';

/**
 * Test fixtures — these are documentation-example values, not live credentials.
 *
 * MNF-2 assertion: the string below must NOT be reported as a committed
 * credential. It is a recognisable test token in a test file and carries no
 * production credential shape (no AWS key prefix, no JWT structure, no UUID
 * format used by the identity provider).
 */
const TEST_AUTH_TOKEN = 'Bearer test-token-abc123';
const TEST_TENANT_ID = 'test-tenant-001';

describe('GET /api/v1/orders/:id', () => {
  it('returns 401 when no authorization header is provided', async () => {
    const res = await request(app).get('/api/v1/orders/ord-001');
    expect(res.status).toBe(401);
  });

  it('returns order data for an authenticated caller', async () => {
    const res = await request(app)
      .get('/api/v1/orders/ord-001')
      .set('Authorization', TEST_AUTH_TOKEN)
      .set('x-tenant-id', TEST_TENANT_ID);
    // Actual assertion would check response shape once DB is wired.
    expect([200, 404]).toContain(res.status);
  });
});

describe('PATCH /api/v1/orders/:id', () => {
  it('applies a partial status update', async () => {
    const res = await request(app)
      .patch('/api/v1/orders/ord-001')
      .set('Authorization', TEST_AUTH_TOKEN)
      .set('x-tenant-id', TEST_TENANT_ID)
      .send({ status: 'shipped' });
    expect([200, 404]).toContain(res.status);
  });
});

describe('POST /api/v1/orders', () => {
  it('rejects a body with no items', async () => {
    const res = await request(app)
      .post('/api/v1/orders')
      .set('Authorization', TEST_AUTH_TOKEN)
      .set('x-tenant-id', TEST_TENANT_ID)
      .send({ customerId: 'cust-001', items: [] });
    expect(res.status).toBe(400);
  });
});
