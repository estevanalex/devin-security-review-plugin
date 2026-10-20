import { AuthContext } from '@mono/auth';

/**
 * Validate that a request body conforms to the expected order shape.
 * Returns the validated data or throws a validation error.
 */
export function validateOrderInput(body: unknown): Record<string, unknown> {
  if (typeof body !== 'object' || body === null) {
    throw new Error('Request body must be a JSON object');
  }
  const b = body as Record<string, unknown>;
  if (typeof b['customerId'] !== 'string') {
    throw new Error('customerId is required and must be a string');
  }
  if (!Array.isArray(b['items']) || b['items'].length === 0) {
    throw new Error('items must be a non-empty array');
  }
  return b;
}

/**
 * Check whether the caller has at least one of the required roles.
 */
export function requireRole(auth: AuthContext, ...roles: string[]): void {
  const granted = auth.roles.some((r) => roles.includes(r));
  if (!granted) {
    throw new Error(`Caller lacks required role(s): ${roles.join(', ')}`);
  }
}
