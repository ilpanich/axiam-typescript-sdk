// CONTRACT.md §10.4 — the optional session-revocation feed poller (contract
// 1.44; AXIAM threats T-39 and T-143).
//
// WHAT THIS NARROWS, AND WHAT IT IS NOT
//
// An AXIAM access token is self-contained and valid for up to fifteen minutes,
// and the §10 guard verifies it locally. A logout, a role removal or an
// account disable therefore does not reach a token already in a caller's hands
// until it expires — §10.2 records that, and the documented answer has been
// "route the decision through gRPC introspection instead", which is correct and
// costs a round trip PER REQUEST.
//
// A deployment may publish `GET /oauth2/revocations`: the base64url-unpadded
// SHA-256 of every session id revoked within the last access-token lifetime. A
// guard that polls it rejects a revoked session within ONE POLL INTERVAL
// instead, for one cacheable fetch per interval.
//
// It is NOT A CONTROL, and every rule below follows from that:
//
//   * Default off. Nothing polls unless a caller attaches one.
//   * Never on the request path. `isRevoked` answers from the cached set and,
//     at most, starts a refresh whose result the NEXT caller sees.
//   * Never fail closed. An unreachable feed, a non-200, a body that does not
//     parse, an `alg` this build does not know — every one behaves exactly as
//     no feed at all. Not as an empty list: an empty list asserts that nothing
//     has been revoked, which is a guard silently honouring no revocations
//     while appearing to honour them.
//   * It only ever rejects. Every §10.1 rule runs first and still decides.
//   * A token with no `sid` is never matched. There is no session behind a
//     client-credentials token, an RPT or a token exchange, and hashing `jti`
//     instead would match nothing while looking like it worked.

import { mayFollow } from '../core/redirectPolicy.js';
import { NetworkError } from '../core/errors.js';
import { isLoopbackHost } from '../core/url.js';
import { createHash } from 'node:crypto';
import { assertFiniteOption } from '../core/guardPolicy.js';
import { fetchWithTls } from './jwks.js';

/**
 * The only digest the feed publishes, and the only one this poller accepts.
 *
 * A document naming anything else is treated as unusable — exactly as an
 * unreachable feed is — rather than as a list of entries that happen not to
 * match. Silently matching nothing is how a guard ends up reporting that it
 * honours revocations while honouring none.
 */
const SUPPORTED_ALG = 'SHA-256';

/** The shortest interval a caller may configure (§10.4 rule 2), in ms. */
export const MIN_POLL_INTERVAL_MS = 15_000;

/** The default interval, and the one §10.4 recommends, in ms. */
export const DEFAULT_POLL_INTERVAL_MS = 30_000;

/**
 * The largest number of entries kept in the cache (§10.4 rule 2).
 *
 * The server bounds the document by its own revocation rate over one token
 * lifetime, so this is defence against a server that stops doing so — a cache
 * with no ceiling is an allocation an unauthenticated endpoint controls.
 * Overflow drops the WHOLE set rather than truncating it: a truncated set is a
 * guard that admits some revoked sessions and reports none, which is worse
 * than one that admits all of them and says the feed is unusable.
 */
export const MAX_ENTRIES = 100_000;

/** How long one feed fetch (connect, headers and body) may take before it counts as a failed one. */
const FEED_TIMEOUT_MS = 5_000;

/** How long a set is held when its document names no usable `ttl`: one access-token lifetime. */
const DEFAULT_TTL_SECONDS = 900;

/** Failures in a row before they are reported (§10.4 rule 2). */
const REPORT_AFTER_FAILURES = 3;

/**
 * The default fetch: an https feed goes over `node:https` with the SDK's TLS 1.3 floor
 * (CONTRACT.md §6.3) and the caller's CA added to the trust store, which the global `fetch`
 * cannot carry.
 */
function feedFetch(ca: string | undefined): (url: string, init: { signal: AbortSignal }) => Promise<Response> {
  return async (url, { signal }) => {
    let current = new URL(url);
    for (let hop = 0; ; hop++) {
      const response =
        current.protocol === 'https:'
          ? await fetchWithTls(
              current.href,
              { headers: { accept: 'application/json' }, signal },
              { ...(ca === undefined ? {} : { ca }) },
            )
          : await fetch(current.href, { method: 'GET', redirect: 'manual', signal });
      const location =
        response.status >= 300 && response.status < 400 ? response.headers.get('location') : null;
      if (location === null || hop === 5) return response;
      const next = new URL(location, current);
      if (!mayFollow(current, next)) return response;
      current = next;
    }
  };
}

/** Options for {@link RevocationFeed}. */
export interface RevocationFeedOptions {
  /** Poll interval in milliseconds. Clamped to {@link MIN_POLL_INTERVAL_MS}. */
  pollIntervalMs?: number;
  /**
   * A PEM CA certificate added to the trust store for the feed, as the client's `customCa` is for
   * its requests (§6). Not used with `fetchImpl`.
   */
  customCa?: string;
  /**
   * Where repeated fetch failures, and the recovery after them, are reported. Defaults to
   * `console.warn`.
   */
  logger?: { warn(event: string, message: string, context?: Record<string, unknown>): void };
  /** Injected for tests. Defaults to a fetch that carries the §6.3 TLS 1.3 floor on an https feed. */
  fetchImpl?: typeof fetch;
  /** Injected for tests. Defaults to `Date.now`. */
  now?: () => number;
}

/**
 * A poller for one deployment's revocation feed.
 *
 * Share one instance across the guards that should poll once between them,
 * rather than once each.
 */
export class RevocationFeed {
  readonly #feedUrl: string;
  readonly #pollIntervalMs: number;
  readonly #fetchImpl: typeof fetch;
  readonly #now: () => number;
  readonly #logger: NonNullable<RevocationFeedOptions['logger']>;

  /**
   * `undefined` means "never successfully fetched", which is NOT the same as
   * an empty set — and is why this is not a bare `Set`.
   */
  #entries: Set<string> | undefined;
  /** When {@link #entries} stops being held: its document's `ttl` after the last good fetch. */
  #expiresAt = 0;
  /** Whether the first fetch has ended. Until then guards wait for it. */
  #attempted = false;
  #failures = 0;
  #lastAttempt: number | undefined;
  /** Collapses a burst of stale-cache callers into one fetch. */
  #inFlight: Promise<void> | undefined;

  /**
   * @throws NetworkError when `baseUrl` is not an absolute `https` URL, or an `http` one on a
   * loopback host (§6).
   */
  constructor(baseUrl: string, options: RevocationFeedOptions = {}) {
    let url: URL;
    try {
      url = new URL('/oauth2/revocations', baseUrl);
    } catch {
      throw new NetworkError('RevocationFeed: baseUrl is not an absolute URL');
    }
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) {
      throw new NetworkError(
        'RevocationFeed: baseUrl must be https (http only on a loopback host) (CONTRACT.md §6)',
      );
    }
    this.#feedUrl = url.toString();
    assertFiniteOption('RevocationFeed', 'pollIntervalMs', options.pollIntervalMs);
    this.#pollIntervalMs = Math.max(
      options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
      MIN_POLL_INTERVAL_MS,
    );
    this.#fetchImpl = options.fetchImpl ?? (feedFetch(options.customCa) as typeof fetch);
    this.#now = options.now ?? Date.now;
    this.#logger = options.logger ?? {
      warn: (event, message) => console.warn(`[axiam-sdk] ${event}: ${message}`),
    };
  }

  /**
   * The feed entry for a `sid`, as the server computes it.
   *
   * Base64url without padding over the claim's EXACT string — never a parsed
   * and re-rendered UUID, or the answer depends on this SDK's parser rather
   * than on the feed.
   */
  static entryFor(sid: string): string {
    return createHash('sha256').update(sid, 'utf8').digest('base64url');
  }

  /**
   * Has this session been revoked, as far as this poller knows?
   *
   * `false` whenever the answer is not a confident yes — a feed never fetched,
   * unreachable, malformed, or simply not listing this session. The caller
   * admits the request in all of those cases, which is §10.4 rule 3 and is the
   * whole reason the feature is safe to turn on.
   *
   * Waits on the network only until the first fetch has ended, and then no
   * longer than its timeout: a stale set starts one fetch in the background
   * and this answers from what is held.
   */
  async isRevoked(sid: string): Promise<boolean> {
    if (!this.#attempted) {
      await this.refresh();
    } else if (this.#lastAttempt === undefined || this.#now() - this.#lastAttempt >= this.#pollIntervalMs) {
      void this.refresh();
    }
    if (this.#now() >= this.#expiresAt) this.#entries = undefined;
    return this.#entries?.has(RevocationFeed.entryFor(sid)) ?? false;
  }

  /** Fetch now, whatever the interval says. For tests, and for warming. */
  async refresh(): Promise<void> {
    this.#inFlight ??= this.#doRefresh().finally(() => {
      this.#inFlight = undefined;
    });
    await this.#inFlight;
  }

  async #doRefresh(): Promise<void> {
    const started = this.#now();
    this.#lastAttempt = started;
    try {
      const { entries, ttlSeconds } = await this.#withTimeout((signal) => this.#fetchOnce(signal));
      this.#entries = entries;
      this.#expiresAt = started + ttlSeconds * 1000;
      if (this.#failures >= REPORT_AFTER_FAILURES) {
        this.#report('the revocation feed loads again');
      }
      this.#failures = 0;
    } catch (err) {
      this.#failures += 1;
      if (this.#failures === REPORT_AFTER_FAILURES) {
        this.#report(
          `the revocation feed failed ${REPORT_AFTER_FAILURES} times in a row: ` +
            (err instanceof Error ? err.message : 'unknown error'),
        );
      }
    } finally {
      this.#attempted = true;
    }
  }

  #report(message: string): void {
    try {
      this.#logger.warn('axiam_sdk.revocation_feed', message);
    } catch {
      // A caller's logger must not break the guard.
    }
  }

  /** Run `fetchOnce` under the feed's own timeout, whether or not it heeds the signal. */
  async #withTimeout<T>(fetchOnce: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`no answer within ${FEED_TIMEOUT_MS} ms`));
      }, FEED_TIMEOUT_MS);
    });
    try {
      return await Promise.race([fetchOnce(controller.signal), timedOut]);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * One fetch. It throws for every kind of failure, which the caller treats
   * identically — see the file header on why "unusable" must not collapse into
   * "empty".
   */
  async #fetchOnce(signal: AbortSignal): Promise<{ entries: Set<string>; ttlSeconds: number }> {
    const response = await this.#fetchImpl(this.#feedUrl, { method: 'GET', signal });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const document: unknown = await response.json();
    if (typeof document !== 'object' || document === null) {
      throw new Error('the document is not a JSON object');
    }
    const { alg, revoked, ttl } = document as { alg?: unknown; revoked?: unknown; ttl?: unknown };
    if (alg !== SUPPORTED_ALG) {
      throw new Error('the document does not use SHA-256');
    }
    if (!Array.isArray(revoked) || revoked.length > MAX_ENTRIES) {
      throw new Error('the document has no usable list');
    }
    return {
      entries: new Set(revoked.filter((e): e is string => typeof e === 'string')),
      ttlSeconds: typeof ttl === 'number' && ttl > 0 ? ttl : DEFAULT_TTL_SECONDS,
    };
  }
}
