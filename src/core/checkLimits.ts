// CONTRACT.md §11.2 rule 15 (contract 1.77): the limits of a check, applied before any request.

import { ValidationError } from '../management/errors.js';

/** The most checks the server evaluates in one batch. */
export const MAX_BATCH_CHECKS = 100;

/** The longest `action` or `scope`, in bytes of UTF-8. */
export const MAX_CHECK_NAME_BYTES = 256;

const utf8 = new TextEncoder();

/**
 * Refuse a check the server would refuse: a name is never cut.
 *
 * @throws ValidationError for an `action` or `scope` longer than 256 bytes of UTF-8.
 * @internal
 */
export function assertCheckNames(operation: string, check: { action: string; scope?: string }): void {
  for (const member of ['action', 'scope'] as const) {
    const value = check[member];
    if (typeof value === 'string' && utf8.encode(value).length > MAX_CHECK_NAME_BYTES) {
      throw new ValidationError(operation, 400, `${operation}: ${member} is longer than ${MAX_CHECK_NAME_BYTES} bytes`, []);
    }
  }
}

/**
 * A batch is refused, not split, above 100 checks.
 *
 * @throws ValidationError
 * @internal
 */
export function assertBatchLimits(checks: ReadonlyArray<{ action: string; scope?: string }>): void {
  if (checks.length > MAX_BATCH_CHECKS) {
    throw new ValidationError(
      'batchCheck',
      400,
      `batchCheck: ${checks.length} checks; one call takes at most ${MAX_BATCH_CHECKS}`,
      [],
    );
  }
  for (const check of checks) assertCheckNames('batchCheck', check);
}
