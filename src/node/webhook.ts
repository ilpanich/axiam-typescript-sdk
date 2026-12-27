// Webhook signature verification (CONTRACT.md §13, T-145; v2 since contract 1.75).
//
// The server's scheme:
//   X-Axiam-Signature: t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]
//   v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
//   v2 = HMAC-SHA-512(secret,
//          "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
// `v2` covers the delivery id and the event type; `v1` covers neither. A version
// occurs twice while a rotated secret is in its grace window.
//
// The raw body is load-bearing: re-serializing parsed JSON before calling
// this changes key order/whitespace and breaks the MAC. Common frameworks
// discard the raw bytes by default — Express's `express.json()` does not
// keep them — so callers MUST capture the untouched bytes off the wire
// (Express `verify` callback, or `express.raw({ type: 'application/json' })`
// on the webhook route) and pass those, not a re-stringified object. See the
// README for the worked receiver example.

import { createHmac, timingSafeEqual } from 'node:crypto';
import { entryClass } from '../core/entryClass.js';
import { assertFiniteOption } from '../core/guardPolicy.js';
import { Sensitive } from '../core/sensitive.js';

/** Default freshness window, in seconds, for the `t=` timestamp (CONTRACT.md §13.2). */
export const DEFAULT_WEBHOOK_TOLERANCE_SEC = 300;

/**
 * Stable, machine-readable reason codes for a failed {@link verifyWebhook}
 * call. Never derived from — and never leaks — the expected/computed
 * signature or the secret (CONTRACT.md §13.3 rule 6).
 */
export type WebhookVerifyFailureReason =
  | 'malformed_header'
  | 'invalid_timestamp'
  | 'signature_mismatch'
  | 'stale_timestamp'
  | 'future_timestamp';

/** The signature version a delivery was verified with. */
export type WebhookSignatureVersion = 'v1' | 'v2';

/**
 * Thrown by {@link verifyWebhook} on any verification failure.
 *
 * @remarks
 * Carries a stable {@link reason} code for programmatic branching. `message`
 * is short and generic — it MUST NOT, and never does, include the expected
 * or computed signature, the secret, or the raw signature header value
 * (CONTRACT.md §13.3 rule 6). Callers should treat any `WebhookVerifyError`
 * uniformly (reject the delivery); the `reason` is for logging/metrics, not
 * for varying the trust decision.
 */
export class WebhookVerifyError extends Error {
  /** Stable reason code — see {@link WebhookVerifyFailureReason}. */
  readonly reason: WebhookVerifyFailureReason;

  constructor(reason: WebhookVerifyFailureReason, message: string) {
    super(message);
    this.name = 'WebhookVerifyError';
    this.reason = reason;
    Object.setPrototypeOf(this, WebhookVerifyError.prototype);
  }
}
entryClass(WebhookVerifyError, 'WebhookVerifyError');

/** The verified event returned by {@link verifyWebhook} on success. */
export interface VerifiedWebhookEvent {
  /** Which signature was checked. Only `'v2'` covers the delivery id and the event type. */
  signatureVersion: WebhookSignatureVersion;
  /**
   * The event type. After `v2` it is the signed `X-Axiam-Event` value; after
   * `v1` it is the string member `event` of the (signed) JSON body, or
   * `undefined`. AXIAM's user events have no such member, so expect `undefined`
   * after `v1`; do not read the unsigned header in its place.
   */
  event?: string;
  /**
   * The signed `X-Axiam-Delivery` value, set after `v2` only. It stays the same
   * over retries, so (webhook, `deliveryId`) is the deduplication key. After
   * `v1` it is `undefined` and there is no safe key.
   */
  deliveryId?: string;
  /**
   * The string member `id` of the delivery body, when it has one. It is NOT the
   * delivery id; do not deduplicate on it, use {@link deliveryId}.
   */
  id?: string;
  /** The verified `t=` timestamp, epoch seconds. */
  timestamp: number;
  /** The JSON-parsed body, when it parses as JSON; `undefined` for a non-JSON payload (the signature is still verified either way). */
  body?: unknown;
  /** The exact raw body bytes that were verified. */
  rawBody: Buffer;
}

/** Options for {@link verifyWebhook}. */
export interface VerifyWebhookOptions {
  /**
   * Freshness window in seconds. Defaults to
   * {@link DEFAULT_WEBHOOK_TOLERANCE_SEC} (300s). Two-sided: a `t=` more
   * than `tolerance` seconds in the past OR more than `tolerance` seconds in
   * the future is rejected (CONTRACT.md §13.3 rule 5 — rejecting
   * future-dated timestamps too is required, not optional, as a guard
   * against clock-skew abuse).
   */
  tolerance?: number;
  /**
   * Injectable "current time" in epoch seconds, for deterministic tests.
   * Defaults to `Math.floor(Date.now() / 1000)`.
   */
  now?: number;
  /**
   * The `X-Axiam-Delivery` header exactly as received. With {@link eventType}
   * it lets the `v2` signature be checked.
   */
  deliveryId?: string;
  /** The `X-Axiam-Event` header exactly as received. */
  eventType?: string;
  /**
   * Refuse a delivery that cannot be checked with `v2`. Off by default. Switch
   * it on when your server is AXIAM 1.8.0 or later.
   */
  requireV2?: boolean;
}

function fail(reason: WebhookVerifyFailureReason, message: string): never {
  throw new WebhookVerifyError(reason, message);
}

const STRICT_HEX_PATTERN = /^[0-9a-fA-F]+$/;
const DIGITS_PATTERN = /^[0-9]+$/;
/** Visible ASCII, the only bytes a signed delivery id or event type may hold. */
const VISIBLE_ASCII_PATTERN = /^[\x21-\x7e]+$/;
const MAX_DELIVERY_ID_LENGTH = 128;
const MAX_EVENT_TYPE_LENGTH = 255;
const MAX_TIMESTAMP = 2n ** 63n - 1n;

/** `value` without the spaces and tabs around it (`trim()` removes more than those). */
function trimBlanks(value: string): string {
  const isBlank = (i: number): boolean => value[i] === ' ' || value[i] === '\t';
  let start = 0;
  let end = value.length;
  while (start < end && isBlank(start)) start += 1;
  while (end > start && isBlank(end - 1)) end -= 1;
  return value.slice(start, end);
}

/**
 * Parse `t=<seconds>,v1=<hex>...,v2=<hex>...` into the timestamp string and the
 * candidate signatures of both versions (CONTRACT.md §13.3 rule 3). An element
 * without `=` is a key with an empty value; unknown keys, the empty one included,
 * are ignored. A header without exactly one `t`, or with neither a `v1` nor a
 * `v2`, is a hard failure.
 */
function parseSignatureHeader(header: string): { t: string; v1: string[]; v2: string[] } {
  let t: string | undefined;
  let tCount = 0;
  const v1: string[] = [];
  const v2: string[] = [];

  for (const rawPair of header.split(',')) {
    const eq = rawPair.indexOf('=');
    const key = trimBlanks(eq === -1 ? rawPair : rawPair.slice(0, eq));
    const value = eq === -1 ? '' : trimBlanks(rawPair.slice(eq + 1));
    if (key === 't') {
      t = value;
      tCount += 1;
    } else if (key === 'v1') {
      v1.push(value);
    } else if (key === 'v2') {
      v2.push(value);
    }
    // Any other key is an unrecognized/future scheme — ignored.
  }

  if (tCount !== 1 || t === undefined) {
    fail('malformed_header', 'signature header must carry exactly one "t" field');
  }
  if (v1.length === 0 && v2.length === 0) {
    fail('malformed_header', 'signature header carries no "v1" or "v2" field');
  }
  return { t, v1, v2 };
}

/**
 * Constant-time comparison of every candidate with `expected`, over decoded
 * bytes. A candidate that does not decode to the right length does not match and
 * does not stop the others.
 */
function matchesAny(candidates: string[], expected: Buffer): boolean {
  let matched = false;
  for (const candidate of candidates) {
    if (candidate.length !== expected.length * 2 || !STRICT_HEX_PATTERN.test(candidate)) continue;
    // `timingSafeEqual` needs equal lengths, which the check above ensures.
    if (timingSafeEqual(Buffer.from(candidate, 'hex'), expected)) matched = true;
  }
  return matched;
}

function isSignable(value: string, maxLength: number): boolean {
  return value.length <= maxLength && VISIBLE_ASCII_PATTERN.test(value);
}

/**
 * Verify an AXIAM webhook delivery's `X-Axiam-Signature` header against the
 * raw request body (CONTRACT.md §13).
 *
 * Verification order: parse the header → two-sided freshness check → if the
 * header has a `v2` and both `deliveryId` and `eventType` were given, check
 * `v2` only (a mismatch is final, whatever `v1` says) → otherwise check `v1`,
 * unless `requireV2` is set.
 *
 * Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server
 * is AXIAM 1.8.0 or later, switch on `requireV2`: without it, somebody who
 * captured a delivery can strip the new signature and replay the body for up to
 * five minutes under another delivery id.
 *
 * @param secret The webhook's plaintext signing secret, wrapped per
 *   CONTRACT.md §7.
 * @param signatureHeader The raw `X-Axiam-Signature` header value. (Do NOT
 *   pass `X-Axiam-Timestamp` here — `t=` in this header is the value
 *   actually covered by the MAC; if you also read the separate
 *   `X-Axiam-Timestamp` header, require it to equal the parsed `t` yourself
 *   before calling this function.)
 * @param body The **exact raw bytes** received off the wire (`Buffer`,
 *   `Uint8Array`, or the identical raw string) — never a re-serialized
 *   `JSON.stringify` of the parsed body, which changes key order/whitespace
 *   and breaks the MAC.
 * @param options The received delivery id and event type, `requireV2`, the
 *   freshness tolerance (default 300s) and a `now` injection seam for tests.
 * @returns The verified event on success.
 * @throws {WebhookVerifyError} On any verification failure. Never throws a
 *   generic `Error` whose message could leak the expected signature.
 */
export function verifyWebhook(
  secret: Sensitive<string>,
  signatureHeader: string,
  body: Buffer | Uint8Array | string,
  options: VerifyWebhookOptions = {},
): VerifiedWebhookEvent {
  assertFiniteOption('verifyWebhook', 'tolerance', options.tolerance);
  // HMAC accepts an empty key, so a secret that was never configured would
  // verify whatever anybody signed with `""`.
  if (!secret?.expose()) {
    fail('signature_mismatch', 'the webhook secret is empty');
  }
  const { t, v1, v2 } = parseSignatureHeader(signatureHeader);

  if (!DIGITS_PATTERN.test(t)) {
    fail('invalid_timestamp', 'signature header "t" is not an integer');
  }
  const timestamp = Number(t);
  if (BigInt(t) > MAX_TIMESTAMP) {
    fail('invalid_timestamp', 'signature header "t" is out of range');
  }

  // Freshness — two-sided (§13.3 rule 5): a future-dated timestamp is
  // rejected exactly like a stale one.
  const nowSec = options.now ?? Math.floor(Date.now() / 1000);
  const tolerance = options.tolerance ?? DEFAULT_WEBHOOK_TOLERANCE_SEC;
  const age = nowSec - timestamp;
  // Negated so that a `now` that is NaN is refused too.
  if (!(age <= tolerance)) {
    fail('stale_timestamp', `timestamp is ${age}s old, outside the ${tolerance}s tolerance`);
  }
  if (!(-age <= tolerance)) {
    fail('future_timestamp', `timestamp is ${-age}s in the future, outside the ${tolerance}s tolerance`);
  }

  const rawBody: Buffer = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body);
  const secretBytes = Buffer.from(secret.expose(), 'utf8');
  const { deliveryId, eventType } = options;
  let signed: { deliveryId: string; eventType: string } | undefined;

  if (v2.length > 0 && typeof deliveryId === 'string' && typeof eventType === 'string') {
    if (!isSignable(deliveryId, MAX_DELIVERY_ID_LENGTH) || !isSignable(eventType, MAX_EVENT_TYPE_LENGTH)) {
      fail('malformed_header', 'the delivery id or event type is not 1 to 128/255 visible ASCII characters');
    }
    const expected = createHmac('sha512', secretBytes)
      .update(`axiam-webhook-v2\n${t}\n${deliveryId}\n${eventType}\n`, 'utf8')
      .update(rawBody)
      .digest();
    // A wrong `v2` is final: falling back to `v1` would let a good old `v1`
    // carry a changed delivery id or event type.
    if (!matchesAny(v2, expected)) {
      fail('signature_mismatch', 'no v2 signature in the header matched the computed HMAC');
    }
    signed = { deliveryId, eventType };
  } else {
    if (options.requireV2) {
      fail('signature_mismatch', 'a v2 signature is required and could not be checked');
    }
    const expected = createHmac('sha256', secretBytes).update(`${t}.`, 'utf8').update(rawBody).digest();
    if (!matchesAny(v1, expected)) {
      fail('signature_mismatch', 'no v1 signature in the header matched the computed HMAC');
    }
  }

  let parsedBody: unknown;
  let event: string | undefined;
  let id: string | undefined;
  try {
    parsedBody = JSON.parse(rawBody.toString('utf8'));
    if (parsedBody !== null && typeof parsedBody === 'object') {
      const obj = parsedBody as Record<string, unknown>;
      if (typeof obj.event === 'string') event = obj.event;
      if (typeof obj.id === 'string') id = obj.id;
    }
  } catch {
    // Signature verification does not depend on the body being JSON; a
    // non-JSON (but correctly signed) payload still verifies, it just
    // carries no `event`/`id` convenience fields.
    parsedBody = undefined;
  }

  return {
    signatureVersion: signed ? 'v2' : 'v1',
    event: signed ? signed.eventType : event,
    deliveryId: signed?.deliveryId,
    id,
    timestamp,
    body: parsedBody,
    rawBody,
  };
}
