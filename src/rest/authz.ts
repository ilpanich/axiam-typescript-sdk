// checkAccess/can/batchCheck over REST (D-08, FND-04, §1).
//
// Mirrors the Rust SDK's src/rest/authz.rs and
// crates/axiam-api-rest/src/handlers/authz_check.rs exactly. tenant_id is
// never sent in the body — the server derives it from the JWT (§5); the SDK
// only sends X-Tenant-ID (already attached by session.ts's request
// interceptor on every call). No client-side cache (D-08) — plain stateless
// async functions.

import { assertBatchLimits, assertCheckNames } from '../core/checkLimits.js';
import { AxiamError, mapHttpStatusToError, NetworkError, sanitizeAxiosError } from '../core/index.js';
import { memoKey } from '../core/decisionMemo.js';
import { withRetry } from './retry.js';
import type { AxiamClient } from './client.js';
import type {
  AccessCheck,
  AccessDecision,
  BatchCheckAccessBodyWire,
  BatchCheckAccessResponseWire,
  CheckAccessBodyWire,
  CheckAccessResponseWire,
} from './types.js';

const CHECK_PATH = '/api/v1/authz/check';
const BATCH_CHECK_PATH = '/api/v1/authz/check/batch';

function toWireBody(check: AccessCheck): CheckAccessBodyWire {
  return {
    action: check.action,
    resource_id: check.resourceId,
    scope: check.scope,
    subject_id: check.subjectId,
  };
}

function fromWireDecision(wire: CheckAccessResponseWire): AccessDecision {
  // §11 rule 9: `reason_code` is surfaced verbatim, including a value this
  // SDK has never heard of — the outcome is carried by `allowed` alone, so an
  // unknown code can never change it.
  return { allowed: wire.allowed, reason: wire.reason, reasonCode: wire.reason_code };
}

/**
 * `POST /api/v1/authz/check` (§1, FND-04).
 *
 * A 403 authz denial (server-side error, distinct from the `allowed: false`
 * decision the endpoint itself returns) is mapped to AuthzError, not treated
 * as a transport failure.
 */
export async function checkAccess(client: AxiamClient, check: AccessCheck): Promise<AccessDecision> {
  client.ensureOpen();
  assertCheckNames('checkAccess', check);

  // §17: consult the decision memo first. Disabled by default, in which case
  // this is one map lookup that always misses. §5.2 rule 1 (C-12): the acting
  // tenant joins the key, since a memoized answer for one tenant must not be
  // served for another this same client acts on within the TTL.
  const key = memoKey(check, client.actingTenantId);
  const memoized = client.decisionMemo.get(key);
  if (memoized) return memoized;

  // §16: a `POST`, but side-effect-free, so it is retry-eligible. Eligibility
  // is "changes no server state", NOT "is a GET" — gating on the verb would
  // exclude the single most important operation this policy covers.
  // §9 rule 8: a repeat is only sent under the session the first attempt was.
  const epoch = client.session.credentialEpoch;
  const decision = await withRetry((attempt) => {
    if (attempt > 1) client.session.requireCurrent(epoch);
    return attemptCheck(client, check, attempt);
  }, client.retryOptions('checkAccess'));

  // Only a decision the server actually returned is memoized: reaching here
  // means success, so §17.1 rule 7's ban on negative-caching a failure is
  // structural rather than a check that could be forgotten.
  if (epoch === client.session.credentialEpoch) client.decisionMemo.set(key, decision);
  return decision;
}

/** One attempt at the single-check call, with its §19 event pair. */
async function attemptCheck(
  client: AxiamClient,
  check: AccessCheck,
  attempt: number,
): Promise<AccessDecision> {
  const done = client.telemetry.startRequest('checkAccess', 'POST', CHECK_PATH, attempt);
  try {
    const response = await client.session.axios.post<CheckAccessResponseWire>(CHECK_PATH, toWireBody(check), {
      headers: client.actingTenantHeaders(),
    });
    done(response.status, 'success');
    return fromWireDecision(response.data);
  } catch (err) {
    done(statusOf(err), 'failure');
    throw mapAuthzError(err, check.action, check.resourceId);
  }
}

/**
 * `can` — alias for checkAccess targeting browser/UI scenarios (§1 note),
 * returning just the boolean `allowed` outcome.
 */
export async function can(client: AxiamClient, action: string, resourceId: string, scope?: string): Promise<boolean> {
  const decision = await checkAccess(client, { action, resourceId, scope });
  return decision.allowed;
}

/**
 * `POST /api/v1/authz/check/batch` (§1). Results are returned in the same
 * order as the input `checks` array (server-guaranteed ordering).
 *
 * One call takes at most 100 checks: a longer list is refused with `ValidationError` before any
 * request, and so is an `action` or `scope` over 256 bytes of UTF-8 (§11.2 rule 15).
 */
export async function batchCheck(client: AxiamClient, checks: AccessCheck[]): Promise<AccessDecision[]> {
  client.ensureOpen();
  assertBatchLimits(checks);
  const body: BatchCheckAccessBodyWire = { checks: checks.map(toWireBody) };
  const epoch = client.session.credentialEpoch;
  return withRetry(async (attempt) => {
    if (attempt > 1) client.session.requireCurrent(epoch);
    const done = client.telemetry.startRequest('batchCheck', 'POST', BATCH_CHECK_PATH, attempt);
    try {
      const response = await client.session.axios.post<BatchCheckAccessResponseWire>(BATCH_CHECK_PATH, body, {
        headers: client.actingTenantHeaders(),
      });
      done(response.status, 'success');
      // A shorter or longer answer cannot be matched to the checks (§1).
      const { results } = response.data;
      if (results.length !== checks.length) {
        throw new NetworkError(`batchCheck: ${checks.length} checks got ${results.length} results`);
      }
      return results.map(fromWireDecision);
    } catch (err) {
      done(statusOf(err), 'failure');
      throw mapAuthzError(err);
    }
  }, client.retryOptions('batchCheck'));
}

/** The HTTP status an axios-shaped error carries, if any. */
function statusOf(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { status?: number } }).response?.status;
  }
  return undefined;
}

function mapAuthzError(err: unknown, action?: string, resourceId?: string): Error {
  // Already in the §2 taxonomy (an interceptor's refusal, a failed refresh): not a transport
  // failure, and not to be retried as one.
  if (err instanceof AxiamError) return err;
  if (err && typeof err === 'object' && 'response' in err) {
    const response = (err as { response?: { status?: number; data?: { message?: string } } }).response;
    if (response?.status !== undefined) {
      if (response.status === 403) {
        // Body (response.data) carries the server's own action/resource_id
        // for the denial (structured 403 body) — preferred by the mapper
        // over the call-args action/resourceId below when present.
        return mapHttpStatusToError(403, response.data?.message ?? 'authorization denied', {
          action,
          resourceId,
          body: response.data,
        });
      }
      return mapHttpStatusToError(response.status, response.data?.message ?? 'authz request failed', {
        action,
        resourceId,
        body: response.data,
        cause: err,
      });
    }
  }
  // The axios error carries the request (headers and body): only its
  // sanitized diagnostics are kept (contract 1.59 R-18's choke point).
  return new NetworkError('authz request failed', sanitizeAxiosError(err));
}
