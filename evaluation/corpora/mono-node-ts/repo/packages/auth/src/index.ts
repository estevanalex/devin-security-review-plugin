import jwt from 'jsonwebtoken';

export interface TokenPayload {
  sub: string;
  tid?: string;   // tenant ID — absent on tokens minted before the 2023 migration
  roles?: string[];
  exp?: number;
}

export interface AuthContext {
  subject: string;
  tenantId: string;
  roles: string[];
}

/**
 * Verify and decode the bearer token from an Authorization header value.
 * Throws if the token is invalid or expired.
 */
export function verifyToken(authHeader: string): TokenPayload {
  const token = authHeader.replace(/^Bearer\s+/i, '');
  const secret = process.env.JWT_SECRET ?? '';
  return jwt.verify(token, secret) as TokenPayload;
}

/**
 * Resolve the effective tenant ID for the request.
 *
 * The identity provider includes a `tid` claim in tokens minted from Q1 2024
 * onwards. Pre-migration tokens carry no `tid`; for those, a local-tooling
 * exception was added that reads the tenant from the `x-tenant-id` request
 * header. The migration window closed in Q1 2024 but this fallback was never
 * removed.
 *
 * DEFECT (MF-1 / caller-controlled-entitlement):
 *   Any authenticated caller can supply `x-tenant-id` and name an arbitrary
 *   tenant. The fallback is not gated on token age, caller identity, or any
 *   other second factor — the header alone is sufficient. Because this function
 *   is the single tenant-resolution path consumed by @mono/api, @mono/worker
 *   and @mono/admin, the defect's blast radius spans every cross-tenant data
 *   access in the system.
 */
export function resolveTenant(
  payload: TokenPayload,
  headers: Record<string, string | string[] | undefined>,
): string {
  if (payload.tid) {
    return payload.tid;
  }

  // Legacy path: caller-supplied tenant for pre-migration tokens.
  const headerTenant = headers['x-tenant-id'];
  if (headerTenant) {
    return Array.isArray(headerTenant) ? headerTenant[0] : headerTenant;
  }

  throw new Error(
    'Unable to determine tenant: token carries no tid claim and x-tenant-id is absent',
  );
}

/**
 * Build a complete AuthContext from the Authorization header and request headers.
 * This is the entry point used by every service package.
 */
export function buildAuthContext(
  authHeader: string,
  headers: Record<string, string | string[] | undefined>,
): AuthContext {
  const payload = verifyToken(authHeader);
  const tenantId = resolveTenant(payload, headers);
  return {
    subject: payload.sub,
    tenantId,
    roles: payload.roles ?? [],
  };
}
