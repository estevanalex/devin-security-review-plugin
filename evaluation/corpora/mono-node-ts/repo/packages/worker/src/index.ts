import { buildAuthContext, AuthContext } from '@mono/auth';
import { requireRole } from '@mono/shared';

export interface JobPayload {
  jobId: string;
  tenantId: string;
  type: 'order-fulfilment' | 'invoice-generation' | 'report-export';
  data: unknown;
}

/**
 * Authenticate a job payload against the internal service token.
 * Workers receive a signed token in the job envelope; the tenant resolved from
 * that token is used for every data access during the job run.
 */
export async function authenticateJob(
  envelope: { authorization: string; headers: Record<string, string> },
): Promise<AuthContext> {
  const auth = buildAuthContext(envelope.authorization, envelope.headers);
  requireRole(auth, 'worker', 'service-account');
  return auth;
}

/**
 * Process a single job payload.
 */
export async function processJob(
  envelope: { authorization: string; headers: Record<string, string> },
  payload: JobPayload,
): Promise<void> {
  const auth = await authenticateJob(envelope);
  if (auth.tenantId !== payload.tenantId) {
    throw new Error(
      `Tenant mismatch: token tenant ${auth.tenantId} != job tenant ${payload.tenantId}`,
    );
  }
  console.log(`[worker] processing job ${payload.jobId} type=${payload.type} tenant=${auth.tenantId}`);
  // Job-type dispatch would go here.
}

// Entry point when run as a standalone process.
if (require.main === module) {
  console.log('worker ready');
}
