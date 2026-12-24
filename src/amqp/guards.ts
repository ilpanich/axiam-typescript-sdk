// Argument checks of the AMQP entry points. Internal: not exported from `axiam-sdk/amqp`.

/**
 * Refuse an absent or zero-length signing key (CONTRACT.md §8 rule 1): HMAC
 * accepts an empty key, so anyone could sign for it.
 *
 * @throws TypeError naming `option`.
 */
export function assertSigningKey(key: Buffer | undefined, option: string): asserts key is Buffer {
  if (!key || key.length === 0) throw new TypeError(`${option}: the signing key is empty`);
}

/**
 * Refuse a freshness window that is not finite (CONTRACT.md §10.1): nothing is
 * ever older than NaN.
 *
 * @throws TypeError naming `option`.
 */
export function assertSkew(skewMs: number | undefined, option: string): void {
  if (skewMs !== undefined && !Number.isFinite(skewMs)) {
    throw new TypeError(`${option}: must be a finite number of milliseconds`);
  }
}
