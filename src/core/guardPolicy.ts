// What a §10 guard is configured to admit (CONTRACT.md §10.1 rules 6 and 14,
// contract 1.75): the expected audience, and UMA permission tokens. Pure
// functions, shared by the verifier and the framework guards.

import { AuthError } from './errors.js';
import { ValidationError } from '../management/errors.js';

/**
 * Clock-skew leeway applied to the `exp` and `nbf` checks (CONTRACT.md §10.1
 * rule 7).
 *
 * A **named, bounded, non-configurable** constant, fixed at the contract's
 * RECOMMENDED 60 seconds. Rule 7 forbids both an inline literal and an
 * operator-settable value that could be widened without bound, so there is
 * deliberately no option to override it — widening the window is a source
 * change, reviewable as such.
 */
export const CLOCK_SKEW_LEEWAY_SEC = 60;

/** The options that state which tokens a guard admits. */
export interface AudiencePolicy {
  /** §10.1 rule 6: one audience or several; the token's `aud` must contain at least one. */
  expectedAudience?: string | readonly string[];
  /** §10.1 rule 6 opt-out: admit a token issued for any audience of this tenant. */
  acceptAnyTenantAudience?: boolean;
  /** §28.5: forbids the opt-out. */
  resourceMetadataUrl?: string;
}

/**
 * The configured audiences, or `[]` for "not configured": nothing, a blank
 * string, an empty list or a list with a blank member. An unset environment
 * variable never means "any".
 */
export function configuredAudiences(value: string | readonly string[] | undefined): string[] {
  const values: readonly unknown[] = typeof value === 'string' ? [value] : (value ?? []);
  return values.every((v) => typeof v === 'string' && v.trim() !== '') ? [...(values as string[])] : [];
}

/**
 * CONTRACT.md §10.1 "Rule 6 at start-up": a guard states its audience or opts
 * out. Returns the audiences to check, `[]` under the opt-out.
 *
 * @throws ValidationError when neither is configured, or the opt-out is
 * combined with an audience or with `resourceMetadataUrl`.
 */
export function assertAudiencePolicy(policy: AudiencePolicy, operation: string): string[] {
  const audiences = configuredAudiences(policy.expectedAudience);
  const optOut = policy.acceptAnyTenantAudience === true;
  const refuse = (message: string): never => {
    throw new ValidationError(operation, 400, `expectedAudience: ${message} (CONTRACT.md §10.1)`, [
      { field: 'expectedAudience', message },
    ]);
  };
  if (optOut && (audiences.length > 0 || policy.resourceMetadataUrl !== undefined)) {
    refuse('acceptAnyTenantAudience cannot be combined with expectedAudience or resourceMetadataUrl');
  }
  if (!optOut && audiences.length === 0) {
    refuse(
      'set expectedAudience to "axiam:user" for a resource server that serves people or "axiam:m2m" ' +
        'for one that serves machines; or set acceptAnyTenantAudience to true, which admits a token ' +
        'issued for any audience of this tenant',
    );
  }
  return audiences;
}

/** One entry of a UMA permission token's `permissions` claim (§20.2). */
export interface AxiamPermission {
  /** The AXIAM resource id (a UUID). */
  resourceId: string;
  /** The actions granted on that resource. */
  resourceScopes: string[];
  /** When this entry expires (epoch seconds). */
  exp: number;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function parsePermission(value: unknown): AxiamPermission | undefined {
  const { resource_id, resource_scopes, exp } = (value ?? {}) as Record<string, unknown>;
  if (
    typeof resource_id !== 'string' ||
    !UUID.test(resource_id) ||
    !Array.isArray(resource_scopes) ||
    !resource_scopes.every((s): s is string => typeof s === 'string') ||
    !isNumericDate(exp)
  ) {
    return undefined;
  }
  // Whole seconds, rounded so that the entry never lives longer than it says.
  return { resourceId: resource_id, resourceScopes: [...resource_scopes], exp: Math.floor(exp) };
}

/** Whether `entry` is still in force, with rule 7's leeway. */
function unexpired(entry: AxiamPermission): boolean {
  return entry.exp + CLOCK_SKEW_LEEWAY_SEC > Date.now() / 1000;
}

/**
 * CONTRACT.md §10.1 **rule 14**: a verified payload that has a `permissions`
 * member is a UMA permission token (an RPT), whatever the value of the member.
 * Returns `undefined` for an ordinary token and, with `accept`, the unexpired
 * entries of an RPT. Pass the verified payload itself, never a claims model.
 *
 * @throws AuthError for an RPT without `accept`, or with an unreadable list.
 */
export function assertPermissionToken(payload: object, accept = false): AxiamPermission[] | undefined {
  if (!Object.prototype.hasOwnProperty.call(payload, 'permissions')) return undefined;
  if (accept !== true) {
    throw new AuthError('token is a UMA permission token, which is not a sign-in (CONTRACT.md §10.1 rule 14)');
  }
  const value = (payload as { permissions?: unknown }).permissions;
  const entries = Array.isArray(value) ? value.map(parsePermission) : [undefined];
  if (entries.some((e) => e === undefined)) {
    throw new AuthError('token carries an unreadable permissions claim (CONTRACT.md §10.1 rule 14)');
  }
  return (entries as AxiamPermission[]).filter(unexpired);
}

/**
 * §11.2 rule 12: whether an RPT's unexpired entries name `action` on
 * `resourceId`. The two UUIDs are compared as values, so case does not count.
 */
export function permissionsCover(
  permissions: readonly AxiamPermission[],
  action: string,
  resourceId: string,
): boolean {
  const wanted = resourceId.toLowerCase();
  return permissions.some(
    (e) => unexpired(e) && e.resourceId.toLowerCase() === wanted && e.resourceScopes.includes(action),
  );
}

/**
 * §10.1 rule 13: a token without a non-empty string `sub` identifies nobody.
 *
 * @throws AuthError
 */
export function assertSubject(payload: object): void {
  const { sub } = payload as { sub?: unknown };
  if (typeof sub !== 'string' || sub === '') {
    throw new AuthError('invalid sub claim: a token needs a non-empty string sub (CONTRACT.md §10.1 rule 13)');
  }
}

/** The last second of the year 9999: the largest time claim read. */
export const MAX_TIME_CLAIM = 253_402_300_799;

/**
 * §10.1 "Time claims": a finite JSON number from 0 to {@link MAX_TIME_CLAIM}. RFC 7519 allows a
 * fraction. NaN and the infinities fail both comparisons (`1e400` decodes to Infinity).
 */
export function isNumericDate(value: unknown): value is number {
  return typeof value === 'number' && value >= 0 && value <= MAX_TIME_CLAIM;
}

/** Whether each of `exp`, `nbf` and `iat` that is present is a {@link isNumericDate}. */
export function hasValidTimeClaims(payload: object): boolean {
  const claims = payload as Record<string, unknown>;
  return ['exp', 'nbf', 'iat'].every(
    (name) => !Object.prototype.hasOwnProperty.call(claims, name) || isNumericDate(claims[name]),
  );
}

/**
 * §10.1 "A tolerance that is not finite": NaN or an infinity is never used.
 *
 * @throws ValidationError naming the option.
 */
export function assertFiniteOption(operation: string, name: string, value: number | undefined): void {
  if (value !== undefined && !Number.isFinite(value)) {
    const message = `${name}: must be a finite number`;
    throw new ValidationError(operation, 400, message, [{ field: name, message }]);
  }
}
