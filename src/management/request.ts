/**
 * The one request path every §27 management operation goes through.
 *
 * §27.8 is explicit that the generated layer MUST sit on the SDK's existing
 * request path and MUST NOT build its own. That is what this module is: 190
 * generated operations all funnel into {@link sendManagement}, so they inherit
 * §3 (CSRF), §4 (the cookie jar), §5 (`X-Tenant-ID`), §6 (TLS), §9 (the
 * reactive single-flight refresh the response interceptor already performs),
 * §16 (retry) and §19 (telemetry) by construction rather than by 190
 * opportunities to forget one.
 */

import { NetworkError } from '../core/errors.js';
import { stepUpMembers, type StepUpOptions } from '../rest/secondFactor.js';
import type { AxiosResponse } from 'axios';

import { AuthError, AxiamError, errorDetailsFromBody, mapHttpStatusToError } from '../core/index.js';
import type { Sensitive } from '../core/sensitive.js';
import { noRefreshReplay } from '../rest/interceptors.js';
import { withRetry } from '../rest/retry.js';
import type { SessionRequestMarks } from '../rest/session.js';
import type { AxiamClient } from '../rest/client.js';
import { ConflictError, NotFoundError, ValidationError, parseFieldErrors } from './errors.js';

/**
 * The HTTP verbs this surface uses. `PATCH` arrived with contract 1.58
 * (`directory.update`, a sparse update); like every other write it is never
 * retried (§27.4 rule 8).
 */
export type ManagementMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** One management call, fully resolved. */
export interface ManagementCall {
  /** `"users.create"` — the registry's namespace-qualified operation name. */
  operation: string;
  /** The HTTP verb. Only `GET` is retry-eligible (§27.4 rule 8). */
  method: ManagementMethod;
  /** `"/api/v1/users/{user_id}"`, ids **not** substituted — the §19.1 label. */
  pathTemplate: string;
  /** The same path with ids substituted, ready to send. */
  path: string;
  /** Query parameters; `undefined` values are dropped rather than sent empty. */
  query?: Record<string, string | undefined>;
  /** The request body, already converted to its wire shape. */
  body?: unknown;
  /**
   * The body carries the caller's `current_password` (§5.2 rule 4, contract
   * 1.74). Such a request is not re-sent by the §9 refresh guard after its
   * `401`: every wrong attempt counts against the tenant's lockout policy, and
   * a refresh-and-replay would spend a second one on a password the server has
   * just refused. A `401` surfaces as `AuthError` at once.
   */
  stepUp?: boolean;
  /**
   * The answer is data for the caller (§27.8 "Raw bodies"): the body is
   * returned as the bytes received, unparsed, as a `Uint8Array`.
   */
  raw?: boolean;
  /** Never retried by §16 although it is a `GET` (§27.8: `download_export`). */
  noRetry?: boolean;
  /** The session an id in {@link path} was taken from, if one was (§27.4 rule 3). @internal */
  pin?: SessionRequestMarks;
  /** Needs no session (§27.4 rule 1; the registry's `authenticated: false`). */
  anonymous?: boolean;
}

/**
 * The optional step-up body of `users.delete_mfa_method` / `users.reset_mfa`
 * (§27.16 (d), §5.2 rule 4): the proofs given and nothing else, no body at all when there is none.
 *
 * @internal — reached through the generated namespace handles.
 */
export function stepUpBody(currentPassword: Sensitive<string> | undefined, more?: StepUpOptions): unknown {
  const proofs = stepUpMembers(currentPassword, more);
  return Object.keys(proofs).length > 0 ? proofs : undefined;
}

/**
 * Issue a management request and return its parsed body.
 *
 * @internal — reached through the generated namespace handles.
 */
export async function sendManagement<T>(client: AxiamClient, call: ManagementCall): Promise<T> {
  // §18.1 rule 4: use-after-close is an error, never a silent reconnect.
  client.ensureOpen();
  const pin = client.pinnedMarks() ?? call.pin;
  if (pin) client.session.requireCurrent(pin.axiamEpoch!);

  // §27.4 rule 1: no session, no wire call. Letting the request go out trades
  // a clear local error for a 401 that then enters the §9 refresh guard and
  // fails there, two indirections from the actual mistake.
  // Without one, such a call is sent with no session credential and starts no refresh.
  const anonymous = !client.session.authenticated && call.anonymous === true;
  if (!client.session.authenticated && !anonymous) {
    throw new AuthError(
      `${call.operation}: no active session — call login() before using the management API`,
    );
  }

  const params = Object.fromEntries(
    Object.entries(call.query ?? {}).filter(([, v]) => v !== undefined),
  );

  // §9 rule 8: a repeat is only sent under the session the first attempt was.
  const epoch = client.session.credentialEpoch;
  const attempt = async (n: number): Promise<T> => {
    if (n > 1) client.session.requireCurrent(epoch);
    const done = client.telemetry.startRequest(call.operation, call.method, call.pathTemplate, n);
    try {
      const response: AxiosResponse<T> = await client.session.axios.request<T>({
        method: call.method,
        url: call.path,
        params,
        data: call.body,
        // §5.2 rule 1: `X-Axiam-Tenant` when this handle acts on a tenant,
        // absent — byte-for-byte what every call here sent before contract
        // 1.51 — otherwise. §27.4 rule 3's {tenant_id} path default is a
        // separate mechanism and is unaffected by this.
        // A request without a body carries no `Content-Type` either (§27.16
        // (d)): axios would otherwise label every bodiless POST/PUT/PATCH
        // `application/x-www-form-urlencoded`. `false` tells it not to.
        headers: call.body === undefined
          ? {
              ...client.actingTenantHeaders(),
              'Content-Type': false,
              ...(call.raw && IS_NODE ? { 'Accept-Encoding': 'gzip, deflate' } : {}),
            }
          : client.actingTenantHeaders(),
        ...(anonymous ? {} : pin),
        ...(call.stepUp ? noRefreshReplay() : {}),
        ...(anonymous ? { ...client.session.oauth2RequestConfig(), ...noRefreshReplay(), axiamDetached: true } : {}),
        ...(call.raw
          ? {
              responseType: 'arraybuffer' as const,
              transformResponse: [readRaw],
              ...(IS_NODE ? { decompress: false } : {}),
            }
          : {}),
      });
      done(response.status, 'success');
      if (call.operation === 'service_accounts.rotate_secret') {
        // `/api/v1/service-accounts/{sa_id}/rotate-secret`
        client.session.dropBearerOf(decodeURIComponent(call.path.split('/').at(-2) ?? ''));
      }
      return call.raw ? ((await decoded(response)) as T) : response.data;
    } catch (err) {
      done(statusOf(err), 'failure');
      throw mapManagementError(call.operation, err);
    }
  };

  // §16.2 and §27.4 rule 8: only reads are retried, and only through the
  // shared runner so the backoff, jitter and `Retry-After` floor are the
  // contract's rather than this module's. No write here is retriable, not even
  // the ones that look idempotent — generating a certificate twice mints two,
  // and rotating a secret twice invalidates the one the caller already stored.
  return withRetry(attempt, {
    ...client.retryOptions(call.operation),
    idempotent: call.method === 'GET' && !call.noRetry,
  });
}

/** Under Node the SDK decompresses a raw answer itself; a browser does it before the SDK sees it. */
const IS_NODE = typeof process !== 'undefined' && process.versions?.node !== undefined;

/**
 * The bytes of a raw answer. axios ends a compressed body that stops early as if it were whole;
 * `DecompressionStream` refuses it, so a cut export is an error.
 */
async function decoded(response: AxiosResponse): Promise<Uint8Array> {
  const bytes = bytesOf(response.data);
  const encoding = String(response.headers['content-encoding'] ?? '').toLowerCase();
  if (!IS_NODE || encoding === '' || encoding === 'identity') return bytes;
  if (encoding !== 'gzip' && encoding !== 'deflate') {
    throw new NetworkError(`the answer has a content encoding this SDK does not read: ${encoding}`);
  }
  try {
    const stream = new Blob([bytes as Uint8Array<ArrayBuffer>]).stream();
    return new Uint8Array(await new Response(stream.pipeThrough(new DecompressionStream(encoding))).arrayBuffer());
  } catch {
    throw new NetworkError('the compressed answer is incomplete');
  }
}

/** A raw answer stays bytes; the body of a failed call is read as everywhere else. */
function readRaw(data: unknown, _headers: unknown, status?: number): unknown {
  if (status !== undefined && status >= 200 && status < 300) return data;
  const text = new TextDecoder().decode(bytesOf(data));
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** The received bytes as a plain `Uint8Array` (Node hands over a `Buffer`, a browser an `ArrayBuffer`). */
function bytesOf(data: unknown): Uint8Array {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice();
  return new TextEncoder().encode(typeof data === 'string' ? data : '');
}

function statusOf(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { status?: number } }).response?.status;
  }
  return undefined;
}

function bodyOf(err: unknown): unknown {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { data?: unknown } }).response?.data;
  }
  return undefined;
}

/**
 * Map a failed management response onto the §2 taxonomy.
 *
 * Delegates to the shared `mapHttpStatusToError` for everything §27 does not
 * classify, so the two mappers cannot drift: this function's whole job is the
 * three statuses §27.4 rule 7 names, and 404 is the one §2 genuinely lacks.
 */
function mapManagementError(operation: string, err: unknown): unknown {
  // Already classified — the response interceptor maps a 401 itself once the
  // §9 refresh it attempted has failed (an `AuthError`, §29.4 / §30.4 /
  // §31.4 / §32.4). It carries no axios response, so without this check it
  // would be re-read below as a transport failure and reported as a
  // `NetworkError`.
  if (err instanceof AxiamError) return err;
  const status = statusOf(err);
  if (status === undefined) {
    // No response at all — a transport failure. The shared mapper owns it.
    return mapHttpStatusToError(0, `${operation}: request failed`, { cause: err });
  }
  const body = bodyOf(err);
  const detail = describe(body);

  if (status === 404) {
    return new NotFoundError(
      operation,
      `${operation}: not found (or not visible to this tenant)${detail}`,
      errorDetailsFromBody(body),
    );
  }
  if (status === 409) {
    // §36.4: a `409` of the `network` operations names its sub-code in
    // `reason_code`. Any string is surfaced as the server spelled it (the
    // vocabulary is open, §36.3 rule 2); a body without one leaves it unset.
    const details = errorDetailsFromBody(body);
    return new ConflictError(operation, `${operation}: conflict${detail}`, details.reasonCode, details);
  }
  if (status === 400 || status === 422) {
    return new ValidationError(
      operation,
      status,
      `${operation}: request rejected${detail}`,
      parseFieldErrors(body),
    );
  }
  // The body rides along so a `403` surfaces the `action` and `resource_id` the
  // server named (§2's SDK-Q02 members; §36.3 rule 1) on the `AuthzError`.
  return mapHttpStatusToError(status, `${operation}${detail}`, { cause: err, body });
}

function describe(body: unknown): string {
  if (typeof body === 'string' && body) return `: ${body}`;
  if (body && typeof body === 'object') {
    const message = (body as { message?: unknown; error?: unknown }).message
      ?? (body as { error?: unknown }).error;
    if (typeof message === 'string') return `: ${message}`;
  }
  return '';
}
