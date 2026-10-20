import { buildAuthContext, AuthContext } from '@mono/auth';

/**
 * Authenticate an admin panel request and verify the caller holds the
 * platform-admin role.
 */
export function authenticateAdmin(
  authHeader: string,
  headers: Record<string, string | string[] | undefined>,
): AuthContext {
  const auth = buildAuthContext(authHeader, headers);
  if (!auth.roles.includes('platform-admin')) {
    throw new Error('Caller lacks platform-admin role');
  }
  return auth;
}

/**
 * List all tenants visible to the calling platform-admin.
 * Result is deliberately narrow — does not return tenant credentials.
 */
export async function listTenants(
  authHeader: string,
  headers: Record<string, string | string[] | undefined>,
): Promise<{ tenantId: string; name: string }[]> {
  authenticateAdmin(authHeader, headers);
  // Placeholder — replaced by DB call in production.
  return [];
}
