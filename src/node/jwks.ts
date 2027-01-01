// Local JWKS verification (D-11, CONTRACT.md §7 defense-in-depth via
// explicit algorithm allowlist) — for BOTH inbound access tokens (§10
// middleware) and relying-party ID tokens (§12.4). One verifier, one cached
// remote key set, two entry points: `verifyAccessToken` and `verifyIdToken`.
// §12 explicitly forbids forking this module for the OIDC flow.
//
// Endpoint: `{baseUrl}/oauth2/jwks` — organization-wide, NOT tenant-scoped,
// serving exactly one EdDSA (Ed25519) key in the common case
// (RESEARCH.md Area 3, mirrors the Rust SDK's src/token/jwks.rs). The key
// set is held by {@link JwksCache}, which implements CONTRACT.md §12.4 rule 2
// itself (contract 1.69, D-10): a single cooldown window for refreshes
// (unknown `kid` included), stale-if-error bounded at TTL + 300 s after the
// last SUCCESSFUL fetch, and an empty key set treated as a failed fetch.
// `jose` still does the key matching (`createLocalJWKSet`) and the
// verification; it no longer fetches, because its remote key set cannot keep
// serving a held key past a failed refresh.
//
// Pitfall 1 (jose is ESM-only): `jose` 5+/6.x ships no CJS entry condition,
// so a tsup CJS build's transpiled `require('jose')` would throw
// `ERR_REQUIRE_ESM`. `createVerifier` obtains jose via a dynamic
// `await import('jose')`, deferring resolution to first call rather than
// module-load time — this keeps `require('axiam-sdk/grpc')` (or any other
// CJS entry that reaches this module) from throwing at import time.

import { assertSecureUrl } from '../core/url.js';
import { AuthError } from '../core/index.js';
import {
  assertAudiencePolicy,
  assertPermissionToken,
  assertSubject,
  CLOCK_SKEW_LEEWAY_SEC,
  hasValidTimeClaims,
} from '../core/guardPolicy.js';
import { sdkTlsOptions } from '../rest/pqKex.js';
import {
  assertIdTokenAlg,
  checkIdTokenClaims,
  ACCEPTED_TOKEN_ALGS,
  idTokenAuthError,
  resolveClockSkewSec,
  type IdTokenClaims,
  type IdTokenExpectations,
} from './oidcIdToken.js';

/** Verified claims carried by an AXIAM access token (the JWT payload {@link Verifier.verifyAccessToken} returns). */
export interface AxiamClaims {
  /** Subject — user ID (UUID). */
  sub: string;
  /** Tenant ID (UUID). */
  tenant_id: string;
  /** Organization ID (UUID), if present. */
  org_id?: string;
  /** Issuer — the AXIAM authorization server that minted the token. */
  iss: string;
  /** Issued-at time (epoch seconds), if present. */
  iat?: number;
  /** Expiry time (epoch seconds); the verifier rejects the token once it has passed. */
  exp: number;
  /** Unique token ID / session id — needed for logout(). */
  jti?: string;
  /** Token audience — "axiam:user" | "axiam:m2m". */
  aud?: string;
  /** OAuth2 scopes (space-separated). */
  scope?: string;
  /**
   * RFC 7800 / RFC 8705 §3.1 confirmation claim — present **only** on a
   * sender-constrained token (CONTRACT.md §10.1 rule 9, contract 1.15).
   *
   * Its presence changes what the token *is*. Without it, the token is a
   * bearer credential: whoever holds it may use it. With it, the token names
   * a key, and accepting it without proving the caller holds that key
   * converts it straight back into a bearer token.
   *
   * {@link Verifier.verifyAccessToken} checks this against the `proofs` you
   * pass it (contract 1.51 fix) — omit `proofs` (or pass `{}`) and a token
   * carrying `cnf` is refused, never silently accepted as a bearer token.
   * Supply the evidence your transport holds (a certificate thumbprint, a
   * verified DPoP key thumbprint, or both) to accept a bound token. See
   * {@link verifyCertificateBinding} / {@link verifyTokenBinding} for the
   * shared implementation `verifyAccessToken` reuses.
   */
  cnf?: CnfClaim;
}

/**
 * RFC 7800 confirmation claim.
 *
 * Deliberately an object with one optional field rather than a union: RFC 7800
 * permits confirmation methods this SDK does not implement, and such a token
 * must still *parse*. What it must not do is validate — see
 * {@link verifyCertificateBinding}.
 */
export interface CnfClaim {
  /**
   * RFC 8705 §3.1 — base64url (unpadded) SHA-256 of the DER client
   * certificate the token was issued to.
   */
  'x5t#S256'?: string;
  /**
   * RFC 9449 §6.1 — base64url (unpadded) RFC 7638 thumbprint of the DPoP
   * public key the token was issued to (contract 1.16).
   */
  jkt?: string;
}

/**
 * The proofs a caller can present for a sender-constrained token
 * (contract 1.16, CONTRACT.md §10.1 rule 9).
 *
 * Both fields are optional because a caller may hold one, both or neither —
 * and "neither" is legitimate for an ordinary bearer token, which is why
 * {@link verifyTokenBinding} accepts `{}` and returns when the token names no
 * confirmation.
 *
 * @remarks
 * **Every thumbprint must come from the transport.** Take the certificate
 * thumbprint from the TLS peer certificate
 * (`TLSSocket.getPeerCertificate().raw` under Node), or from a *trusted*
 * terminating proxy over a channel your application controls. Never from a
 * caller-settable header: a forgeable input makes the mechanism decorative.
 */
export interface PresentedProofs {
  /** RFC 8705 §3.1 `x5t#S256` of the peer certificate on this connection. */
  certificateThumbprint?: string;
  /**
   * RFC 9449 §6.1 `jkt` of the key that signed a DPoP proof this SDK has
   * **already verified** for this request's `htm`/`htu`.
   *
   * Supplying a value here asserts the proof checked out. A thumbprint lifted
   * off an unverified proof would let a proof captured from any other
   * endpoint authorize this request.
   */
  dpopThumbprint?: string;
}

/**
 * CONTRACT.md §10.1 **rule 9** — enforce a token's sender constraint against
 * the certificate the caller presented on **this** connection
 * (RFC 8705 §3, contract 1.15).
 *
 * `presentedThumbprint` is the RFC 8705 §3.1 `x5t#S256` of the peer
 * certificate: base64url, **unpadded**, SHA-256 over the **DER** encoding.
 * {@link certificateThumbprintS256} computes it from DER bytes.
 *
 * | token's `cnf` | `presentedThumbprint` | result |
 * |---|---|---|
 * | absent | anything | returns — an ordinary bearer token |
 * | `x5t#S256` | equal | returns |
 * | `x5t#S256` | different, or `undefined` | **throws** |
 * | present, no `x5t#S256` | anything | **throws** |
 *
 * The first row is why adopting this rule breaks nothing: an unbound token is
 * still accepted whether or not a certificate is present. The last row is the
 * one that is easy to get wrong — a `cnf` naming a method this SDK cannot
 * check is an *unverifiable constraint*, never *no constraint*. Read the
 * other way, a sender-constrained token silently degrades to a bearer token
 * the day a newer AXIAM issues a confirmation this SDK predates.
 *
 * @remarks
 * **The thumbprint must come from the transport.** Take it from the TLS peer
 * certificate (`TLSSocket.getPeerCertificate().raw` under Node) or from a
 * value a *trusted* terminating proxy forwarded over a channel your
 * application controls. Never from a caller-settable request header: a
 * forgeable input makes the whole mechanism decorative.
 *
 * @throws {Error} on any of the three rejecting rows. The §10 middleware
 * wraps this into an `AuthError`.
 */
export function verifyCertificateBinding(
  claims: Pick<AxiamClaims, 'cnf'>,
  presentedThumbprint: string | undefined,
): void {
  const cnf = claims.cnf;
  if (cnf === undefined || cnf === null) return;

  const expected = cnf['x5t#S256'];
  if (typeof expected !== 'string' || expected.length === 0) {
    // Includes the DPoP case: this entry point has no proof to check, so a
    // `jkt`-bound token is refused rather than silently downgraded.
    throw new Error(
      'token carries a cnf confirmation naming a method this entry point cannot verify ' +
        '(CONTRACT.md §10.1 rule 9 — an unverifiable constraint is not an absent one; ' +
        'use verifyTokenBinding for DPoP)',
    );
  }
  // A token naming BOTH methods is a conjunction (contract 1.16): this
  // function can establish one half and must not answer for the whole.
  // Refusing here is what stops "check whichever we can".
  if (typeof cnf.jkt === 'string' && cnf.jkt.length > 0) {
    throw new Error(
      'token names both a certificate and a DPoP key; both must hold ' +
        '(CONTRACT.md §10.1 rule 9) — use verifyTokenBinding',
    );
  }
  if (presentedThumbprint === undefined) {
    throw new Error('token is certificate-bound but no client certificate was presented');
  }
  if (!constantTimeEqual(expected, presentedThumbprint)) {
    throw new Error('token is bound to a different client certificate than the one presented');
  }
}

/**
 * CONTRACT.md §10.1 **rule 9** — enforce a token's sender constraint against
 * **every** proof the caller presented (contract 1.16).
 *
 * This is the full rule, and the one to use unless your transport genuinely
 * cannot produce a DPoP thumbprint.
 *
 * | token's `cnf` | certificate | DPoP | result |
 * |---|---|---|---|
 * | absent | anything | anything | returns — an ordinary bearer token |
 * | `x5t#S256` | equal | ignored | returns |
 * | `x5t#S256` | different or absent | ignored | **throws** |
 * | `jkt` | ignored | equal | returns |
 * | `jkt` | ignored | different or absent | **throws** |
 * | both | equal | equal | returns — **conjunction** |
 * | both | either wrong or missing | — | **throws** |
 * | present, names neither | anything | anything | **throws** |
 *
 * Two rows carry the weight. **Both present is a conjunction**: an operator
 * who turned on two constraints asked for two, and satisfying the more
 * convenient one is not compliance. **Names neither is a refusal**: a
 * confirmation this SDK cannot interpret is an unverifiable constraint, and
 * reading it as "unconstrained" is the exact downgrade rule 9 exists to
 * prevent. That includes an *empty* `cnf` — which is also how proto3 delivers
 * an empty `CnfClaim` over gRPC (§10.3 rule 3).
 *
 * @remarks
 * This function compares thumbprints; it does **not** verify proofs. Supply
 * `dpopThumbprint` only after checking the proof's signature, `htm`, `htu`,
 * `iat` and `jti` for *this* request.
 *
 * @throws {Error} on any rejecting row. The §10 middleware wraps this into an
 * `AuthError`.
 */
export function verifyTokenBinding(
  claims: Pick<AxiamClaims, 'cnf'>,
  proofs: PresentedProofs = {},
): void {
  const cnf = claims.cnf;
  // The fast path, and the common one. First on purpose: an unbound token is
  // accepted with no proofs at all, which is what keeps existing deployments
  // working when a guard adopts this rule.
  if (cnf === undefined || cnf === null) return;

  const expectedCert = typeof cnf['x5t#S256'] === 'string' && cnf['x5t#S256'].length > 0
    ? cnf['x5t#S256']
    : undefined;
  const expectedJkt = typeof cnf.jkt === 'string' && cnf.jkt.length > 0 ? cnf.jkt : undefined;

  if (expectedCert === undefined && expectedJkt === undefined) {
    throw new Error(
      'token carries a cnf confirmation naming no method this SDK can verify ' +
        '(CONTRACT.md §10.1 rule 9 — an unverifiable constraint is not an absent one)',
    );
  }

  // Each arm that applies must pass. Written as two independent checks rather
  // than a switch on the pair precisely so "both named" needs no branch of its
  // own — it is simply the case where both run.
  if (expectedCert !== undefined) {
    if (proofs.certificateThumbprint === undefined) {
      throw new Error('token is certificate-bound but no client certificate was presented');
    }
    if (!constantTimeEqual(expectedCert, proofs.certificateThumbprint)) {
      throw new Error('token is bound to a different client certificate than the one presented');
    }
  }

  if (expectedJkt !== undefined) {
    if (proofs.dpopThumbprint === undefined) {
      throw new Error('token is DPoP-bound but no verified DPoP proof was presented');
    }
    if (!constantTimeEqual(expectedJkt, proofs.dpopThumbprint)) {
      throw new Error('token is bound to a different DPoP key than the one presented');
    }
  }
}

/**
 * Constant-time string comparison for {@link verifyCertificateBinding}.
 *
 * The thumbprint is usually public — it derives from a certificate sent in the
 * clear during the handshake — so this is defence in depth. It matters most
 * for a self-signed client, where the registered thumbprint is the whole
 * credential. Hand-rolled rather than `crypto.timingSafeEqual` so that this
 * function stays usable in the browser build, where `node:crypto` is absent.
 */
function constantTimeEqual(a: string, b: string): boolean {
  // Length inequality short-circuits, leaking only the length. Both operands
  // are fixed-length base64url SHA-256 digests whenever either is well-formed.
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Compute the RFC 8705 §3.1 `x5t#S256` thumbprint of a DER client
 * certificate: base64url-encoded SHA-256, **without** padding.
 *
 * Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as
 * omitting `=`, and a padded value will not compare equal to what AXIAM put in
 * the token.
 *
 * Node only (it needs `node:crypto`). A browser-side guard has no peer
 * certificate to fingerprint in the first place.
 */
export async function certificateThumbprintS256(der: Uint8Array): Promise<string> {
  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(der).digest('base64url');
}

/** Path (relative to the client base URL) of the org-wide JWKS endpoint. */
export const JWKS_PATH = '/oauth2/jwks';

const COOLDOWN_DURATION_MS = 60_000;
const TIMEOUT_DURATION_MS = 5_000;
/** Default and maximum lifetime of a fetched key set (CONTRACT.md §12.4 rule 2, contract 1.69; D-10). */
const JWKS_MAX_TTL_MS = 300_000;
/** How long past its TTL a held set keeps verifying while every refresh fails (contract 1.69; D-10). */
const JWKS_MAX_STALE_MS = 300_000;
/**
 * The largest JWKS response body read, in bytes: 50 KiB, the cap the Java SDK applies. A one-key
 * EdDSA set is a few hundred bytes, so this is generous; CONTRACT.md §12.4 states no figure.
 */
const JWKS_MAX_BODY_BYTES = 50 * 1024;

/**
 * The response body as parsed JSON, read through a byte cap. A declared `Content-Length` over the cap
 * is refused before a byte is read; otherwise the stream is counted and cancelled (closing the
 * connection) at the first byte past the cap, so a hostile endpoint is never buffered whole. Either
 * refusal throws, which is a failed refresh. Used by both fetch paths.
 */
async function readCappedJson(res: Response, maxBytes: number): Promise<unknown> {
  const declared = res.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared.trim()) && Number(declared) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error('JWKS response too large');
  }
  const reader = res.body?.getReader();
  if (reader === undefined) throw new Error('JWKS response has no body');
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error('JWKS response too large');
    }
    chunks.push(value);
  }
  return JSON.parse(new TextDecoder().decode(Buffer.concat(chunks)));
}

/** The lifetime the response advertises, clamped to {@link JWKS_MAX_TTL_MS}; the default when it advertises none. An advertised value is clamped silently. */
function ttlFromResponse(res: Response): number {
  const m = /(?:^|[\s,])max-age=(\d+)/i.exec(res.headers.get('cache-control') ?? '');
  if (m === null) return JWKS_MAX_TTL_MS;
  const ms = Number(m[1]) * 1000;
  return Number.isFinite(ms) ? Math.min(ms, JWKS_MAX_TTL_MS) : JWKS_MAX_TTL_MS;
}

/**
 * The TLS material the JWKS fetch presents, the same material the REST client
 * uses (CONTRACT.md §6 `customCa`, §6.1 client identity): `ca` extends server
 * trust, `cert`/`key` are the client identity. There is deliberately no
 * verification switch; strict server verification stays at its default.
 */
export interface JwksTlsOptions {
  /** PEM bundle trusted in addition to the default roots (§6). */
  ca?: string;
  /** PEM client-certificate chain (§6.1). */
  cert?: string;
  /** PEM private key for `cert` (§6.1). Secret: never logged or retained. */
  key?: string;
  /** §6.2 rule 8: `SecP384r1MLKEM1024` first. */
  preferStrongestKex?: boolean;
}

/**
 * `fetch` over `node:https` with explicit TLS material. Node's global `fetch`
 * takes no CA, client identity or minimum protocol version (only a dispatcher
 * from the separate `undici` package, which this SDK does not depend on), so
 * every https fetch the SDK makes itself takes this path: it always carries
 * the §6.3 TLS 1.3 floor, and `tls` adds a private CA or mTLS identity.
 * Exported for the revocation feed; not part of the package surface. It never follows a redirect and honours `signal`
 * for cancellation and the deadline. Only `200` and `304` are answered; any
 * other status destroys the response and rejects at once. The returned promise
 * settles exactly once on every path.
 */
export async function fetchWithTls(
  url: string,
  init: { headers: Record<string, string>; signal: AbortSignal },
  tls: JwksTlsOptions,
): Promise<Response> {
  // `.default` is the live CommonJS module object (what instrumentation such as msw patches), not the ESM snapshot of its named exports.
  const https = (await import('node:https')).default;
  const { Readable } = await import('node:stream');
  const tlsMod = await import('node:tls');
  // `ca` would REPLACE the process trust store (bundled roots, OpenSSL's under
  // --use-openssl-ca, NODE_EXTRA_CA_CERTS). CONTRACT.md §6 makes `customCa` an
  // ADDED anchor, so it goes into a secure context that starts from that store.
  let secureContext: import('node:tls').SecureContext | undefined;
  // §6.3: TLS 1.3 minimum; §6.2: the hybrid-first group list where the runtime has it. This agent only.
  const groups = sdkTlsOptions(tls.preferStrongestKex);
  if (tls.ca !== undefined) {
    secureContext = tlsMod.createSecureContext({
      ...(tls.cert !== undefined ? { cert: tls.cert } : {}),
      ...(tls.key !== undefined ? { key: tls.key } : {}),
      ...groups,
    });
    (secureContext as unknown as { context: { addCACert(pem: string): void } }).context.addCACert(tls.ca);
  }
  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const settle = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      fn();
    };
    const agent = new https.Agent(
      secureContext !== undefined
        ? { secureContext }
        : {
            ...(tls.cert !== undefined ? { cert: tls.cert } : {}),
            ...(tls.key !== undefined ? { key: tls.key } : {}),
            ...groups,
          },
    );
    const fail = (message = 'unexpected JWKS status'): void => {
      agent.destroy();
      settle(() => reject(new Error(message)));
    };
    const req = https.request(
      url,
      { method: 'GET', headers: init.headers, signal: init.signal, agent },
      (res) => {
        try {
          const status = res.statusCode ?? 0;
          if (status !== 200 && status !== 304) {
            res.destroy();
            fail();
            return;
          }
          const headers = new Headers();
          for (const [name, value] of Object.entries(res.headers)) {
            if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(', ') : value);
          }
          if (status === 304) res.resume();
          const body = status === 304 ? null : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>);
          const response = new Response(body, { status, headers }); // built before settling: a throw here lands in the catch
          res.on('close', () => agent.destroy());
          settle(() => resolve(response));
        } catch {
          res.destroy();
          fail();
        }
      },
    );
    req.on('error', (err) => {
      agent.destroy();
      settle(() => reject(err));
    });
    req.on('close', () => {
      // Closed before any response was delivered: nothing else will settle us.
      if (!settled) fail('JWKS request closed before a response');
    });
    req.end();
  });
}

type JoseModule = typeof import('jose');
type KeyResolver = ReturnType<JoseModule['createLocalJWKSet']>;

/**
 * The verifier's key-set cache (CONTRACT.md §12.4 rule 2, contract 1.69).
 *
 * - **Age** is measured from the last *successful* fetch (a `200` with at least
 *   one key, or a `304` to a conditional request); a failed refresh — transport
 *   error, any other status, a non-JWKS body, an EMPTY key set — never replaces
 *   the held keys and never moves that anchor.
 * - **TTL** is the response's `Cache-Control: max-age`, 300 s when it has none,
 *   and at most 300 s.
 * - **Stale-if-error**: held keys verify until exactly TTL + 300 s after the
 *   anchor; from then on every token is refused until a fetch succeeds.
 * - **One window for every refresh** (TTL-due and unknown-`kid` alike): at most
 *   one attempt per {@link COOLDOWN_DURATION_MS}, a failed attempt counted. An
 *   unknown-`kid` refresh that fails refuses that token and changes nothing else.
 * - Concurrent callers share one in-flight fetch.
 */
class JwksCache {
  #resolver: KeyResolver | undefined;
  #etag: string | undefined;
  #anchorMs = 0;
  #ttlMs = JWKS_MAX_TTL_MS;
  #lastAttemptMs: number | undefined;
  #inflight: Promise<void> | undefined;
  /** Held privately: it may carry the client key, and must not be an enumerable property. */
  readonly #tls: JwksTlsOptions | undefined;

  constructor(
    private readonly jwksUri: string,
    private readonly jose: JoseModule,
    tls?: JwksTlsOptions,
  ) {
    this.#tls = tls;
  }

  /** The key resolver handed to `jwtVerify`. */
  readonly getKey = async (
    ...args: Parameters<KeyResolver>
  ): Promise<Awaited<ReturnType<KeyResolver>>> => {
    // Held keys are not trusted while the age is negative (a clock stepped back) nor past the bound.
    const usable = (): KeyResolver | undefined =>
      this.#resolver !== undefined &&
      Date.now() >= this.#anchorMs &&
      Date.now() < this.#anchorMs + this.#ttlMs + JWKS_MAX_STALE_MS
        ? this.#resolver
        : undefined;

    // A refresh is due when nothing is held, the held set is past its TTL, or the clock
    // moved backwards (negative age: never fresh). A verification whose held set is still
    // usable does not wait for it; one with nothing usable waits for the (single-flight,
    // self-bounded) fetch.
    const nowMs = Date.now();
    if (this.#resolver === undefined || nowMs < this.#anchorMs || nowMs >= this.#anchorMs + this.#ttlMs) {
      const refresh = this.#refreshIfAllowed();
      if (usable() === undefined) await refresh;
    }

    const held = usable();
    if (held === undefined) {
      throw new this.jose.errors.JOSEError('the JSON Web Key Set is unavailable');
    }
    try {
      return await held(...args);
    } catch (err) {
      if (!(err instanceof this.jose.errors.JWKSNoMatchingKey)) throw err;
      // Unknown kid: a refresh like any other, in the same window.
      await this.#refreshIfAllowed();
      const refreshed = usable();
      if (refreshed === undefined) throw err;
      return refreshed(...args);
    }
  };

  async #refreshIfAllowed(): Promise<void> {
    if (this.#inflight !== undefined) return this.#inflight;
    const now = Date.now();
    const sinceLast = this.#lastAttemptMs === undefined ? Infinity : now - this.#lastAttemptMs;
    if (sinceLast >= 0 && sinceLast < COOLDOWN_DURATION_MS) return; // (a backwards clock never blocks)
    this.#lastAttemptMs = now; // a failed attempt counts toward the window
    this.#inflight = this.#fetch()
      // A failed refresh changes nothing. It is recorded once per attempt (the window
      // bounds the rate), by the kind of failure only.
      .catch((err: unknown) => {
        // eslint-disable-next-line no-console
        console.warn(
          `[axiam-sdk] the JSON Web Key Set could not be fetched (${err instanceof Error ? err.name : 'unknown'})`,
        );
      })
      .finally(() => {
        this.#inflight = undefined;
      });
    return this.#inflight;
  }

  async #fetch(): Promise<void> {
    const conditional = this.#resolver !== undefined && this.#etag !== undefined;
    const headers = { accept: 'application/json', ...(conditional ? { 'if-none-match': this.#etag as string } : {}) };
    const signal = AbortSignal.timeout(TIMEOUT_DURATION_MS);
    // An https fetch carries the §6.3 floor and any TLS material; the global `fetch` can carry neither (#175).
    const res =
      new URL(this.jwksUri).protocol === 'https:'
        ? await fetchWithTls(this.jwksUri, { headers, signal }, this.#tls ?? {})
        : await fetch(this.jwksUri, { redirect: 'manual', signal, headers });
    if (res.status === 304 && conditional) {
      await res.body?.cancel().catch(() => undefined);
      this.#anchorMs = Date.now();
      this.#ttlMs = ttlFromResponse(res);
      return;
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => undefined); // release the connection
      throw new Error('unexpected JWKS status');
    }
    const doc = (await readCappedJson(res, JWKS_MAX_BODY_BYTES)) as { keys?: unknown };
    const isJwk = (k: unknown): boolean =>
      typeof k === 'object' && k !== null && !Array.isArray(k) && typeof (k as { kty?: unknown }).kty === 'string';
    if (typeof doc !== 'object' || doc === null || !Array.isArray(doc.keys) || !doc.keys.some(isJwk)) {
      throw new Error('not a JWKS document with a key');
    }
    // Entries are taken one by one: a JWK object with a string `kty` counts even if jose cannot
    // use it (it is skipped at lookup); anything else is dropped rather than refusing the set.
    // §12.4 rule 1: a key whose `alg` is present and is not a string is dropped here, so that
    // nothing rests on how `jose` reads it.
    const usable = (doc.keys as unknown[])
      .filter(isJwk)
      .filter((k) => !Object.prototype.hasOwnProperty.call(k, 'alg') || typeof (k as { alg: unknown }).alg === 'string');
    const resolver = this.jose.createLocalJWKSet({ keys: usable } as Parameters<JoseModule['createLocalJWKSet']>[0]);
    this.#resolver = resolver;
    const etag = res.headers.get('etag');
    // An ETag with a control character or over 256 bytes is never stored or echoed.
    this.#etag =
      etag !== null && Buffer.byteLength(etag) <= 256 && !/[\x00-\x1f\x7f]/.test(etag) ? etag : undefined;
    this.#anchorMs = Date.now();
    this.#ttlMs = ttlFromResponse(res);
  }
}

export { CLOCK_SKEW_LEEWAY_SEC };

/**
 * The verification policy {@link Verifier.verifyAccessToken} enforces, per
 * CONTRACT.md §10.1.
 *
 * `expectedTenantId` is **required** (rule 4): the `/oauth2/jwks` trust
 * anchor is organization-wide, so a valid signature proves only "some tenant
 * in this organization". `expectedIssuer` is **conditional**
 * (rule 5): omitted means the check is not performed, and the SDK never assumes
 * a default issuer. `expectedAudience` (rule 6) is required unless
 * `acceptAnyTenantAudience` opts out; no default audience is filled in.
 */
export interface AccessTokenExpectations {
  /**
   * §10.1 rule 4 — the tenant this resource server is configured for. The
   * token's `tenant_id` claim MUST equal it; an absent claim, an empty
   * expectation, or a mismatch all reject (fail closed).
   */
  expectedTenantId: string;
  /** §10.1 rule 5 — expected `iss`. Omit for no issuer check. */
  expectedIssuer?: string;
  /**
   * §10.1 rule 6 — expected `aud`, one value or several; the token's `aud` must
   * contain at least one. A resource server guarding user-facing routes SHOULD
   * pass `"axiam:user"`, one serving machines `"axiam:m2m"`. Required unless
   * `acceptAnyTenantAudience` is set.
   */
  expectedAudience?: string | readonly string[];
  /**
   * §10.1 rule 6 opt-out: admit a token of this tenant issued for any audience,
   * one minted for another resource server or a machine included. Every other
   * rule still applies. Cannot be combined with `expectedAudience`.
   */
  acceptAnyTenantAudience?: boolean;
  /**
   * §10.1 rule 14: admit a UMA permission token (an RPT), which is refused by
   * default. For a UMA resource server only; it does not replace the audience.
   */
  acceptPermissionTokens?: boolean;
}

/** Verifies an AXIAM access token's EdDSA signature against the org-wide remote JWKS. */
export interface Verifier {
  /**
   * Verify `token` against the **complete** CONTRACT.md §10.1 minimum
   * local-verification set and return its claims.
   *
   * | § | rule | how it is enforced |
   * |---|---|---|
   * | 1 | signature | {@link ACCEPTED_TOKEN_ALGS} (`EdDSA`, `ES384`) is checked by `jose` against the JWS header *before* the remote key set function is invoked, so `alg: none` and an HS-signed token bearing an EdDSA `kid` are rejected without a key lookup. The key selected by `kid` must be of the type the header's `alg` belongs to, with that `alg` or none. |
   * | 2 | `exp` | `requiredClaims: ['exp']` — `jose` only checks `exp` *if present* by default, so an absent `exp` (a permanent credential) would otherwise sail through. A non-numeric `exp` is rejected by `jose`'s own type check. |
   * | 3 | `nbf` | honoured by `jose` when present, bounded by {@link CLOCK_SKEW_LEEWAY_SEC}. |
   * | 4 | `tenant_id` | asserted against {@link AccessTokenExpectations.expectedTenantId}; absent claim, absent expectation, or mismatch all reject. |
   * | 5 | `iss` | checked only when `expectedIssuer` is supplied. |
   * | 6 | `aud` | must contain an `expectedAudience` value unless `acceptAnyTenantAudience` is set; with neither, the call rejects with a `ValidationError` before reading the token. |
   * | 14 | `permissions` | (contract 1.75) a payload with a `permissions` member is a UMA permission token and is refused unless `acceptPermissionTokens` is set and the claim is well-formed. |
   * | 7 | clock skew | {@link CLOCK_SKEW_LEEWAY_SEC}, passed as `clockTolerance`. |
   * | 9 | `cnf` | (contract 1.51 fix) `proofs` defaults to `{}` — no evidence — so a token carrying `cnf` is refused unless the caller supplies matching evidence. Enforced by handing the verified claims and `proofs` to {@link verifyTokenBinding}, the same function {@link verifyCertificateBinding}, `authenticateRequest` and a hand-rolled guard share, so local verification never disagrees with itself about whether a token is a bearer token. An unbound token is unaffected whether or not `proofs` is supplied. |
   * | 10 | `typ` | (contract 1.68) a header `typ` that is present must be `at+jwt` (case-insensitive, `application/` allowed); `JWT`, `logout+jwt`, `secevent+jwt` and every `axiam-…+jwt` purpose type are refused. No `typ` is not refused by this rule. See `isAccessTokenTyp` (exported from `axiam-sdk/node`). |
   * | 11 | `purpose` | (contract 1.68) a payload carrying a `purpose` member is refused, whatever its value. |
   * | 12 | `kid` | (contract 1.68) a header with no `kid` is refused before any key lookup — there is no "only key in the set" fallback on this path. An unknown `kid` follows the §12.4 rule 2 re-fetch window. |
   *
   * **`proofs` and which entry point to call.** This method is the SDK's
   * documented §10 guard entry point (see {@link verifySignatureOnlyUnchecked}),
   * and until the contract 1.51 fix it applied rules 1–8 only: it had no
   * transport to ask for a certificate, so it silently treated every
   * `cnf`-bound token as an ordinary bearer credential — precisely the
   * SEC-071/SEC-080 downgrade §10.1 rule 9 exists to close, and exactly what
   * every device token `authenticateDevice()` (§6.1) mints. `proofs` is now
   * how a caller supplies that evidence: a certificate thumbprint the
   * transport verified for this connection, a DPoP key thumbprint from a
   * proof the caller has **itself** verified per §21.7, or both. Omitting it
   * (or passing `{}`) is exactly {@link verifySignatureOnlyUnchecked}'s
   * opposite number for rule 9 — refuse rather than guess — and is the
   * correct default for a caller with no transport evidence to offer; an
   * unbound token is accepted either way, which is what keeps every existing
   * bearer-only deployment working unchanged.
   *
   * Rejects with the underlying error on any failed rule; the §10 middleware
   * wraps that into an `AuthError`.
   */
  verifyAccessToken(
    token: string,
    expectations: AccessTokenExpectations,
    proofs?: PresentedProofs,
  ): Promise<AxiamClaims>;

  /**
   * Verify **only** the signature of `token` — CONTRACT.md §10.1's
   * "raw signature-only primitive".
   *
   * @remarks
   * **This is not a guard.** It performs no `exp`, `nbf`, `tenant_id`, `iss`,
   * `aud` or `cnf` (rule 9) check whatsoever: an expired token, a
   * not-yet-valid token, a token minted for a *different tenant* in the same
   * organization, and a certificate- or DPoP-bound token presented with no
   * evidence at all, all pass. It exists only for integrators deliberately
   * implementing their own policy on top of the signature — the `Unchecked`
   * suffix is there to make that omission obvious at the call site. Anything
   * guarding a route MUST use {@link Verifier.verifyAccessToken}, passing
   * `proofs` when it may see a certificate- or DPoP-bound token (or, better,
   * the §10 middleware built on it, which does this automatically).
   */
  verifySignatureOnlyUnchecked(token: string): Promise<AxiamClaims>;
}

/**
 * The relying-party half of the same verifier (CONTRACT.md §12.4): validates
 * an OIDC **ID token** rather than an AXIAM access token.
 *
 * @remarks
 * Kept as its own interface, and *added* to the object {@link createVerifier}
 * returns rather than to {@link Verifier} itself, so existing code that
 * implements `Verifier` (e.g. a hand-rolled test double supplied as
 * `VerifiableSession.jwksVerifier`) keeps compiling — contract 1.4 is
 * additive.
 */
export interface IdTokenVerifier {
  /**
   * Validate an OIDC ID token per CONTRACT.md §12.4 and return its claims.
   *
   * Enforces rule 1 (`alg` MUST be `EdDSA` or `ES384`, read from the header *before* any
   * signature work — `none` and every other algorithm rejected), rule 2
   * (signature against the key selected by `kid`, with the single
   * JWKS re-fetch policy §10 already implements), then rules 3–6 via
   * {@link checkIdTokenClaims}. Rejects with `AuthError` carrying the
   * matching §12.3 reason code on the first failure.
   */
  verifyIdToken(token: string, expectations: IdTokenExpectations): Promise<IdTokenClaims>;
}

/**
 * The concrete verifier {@link createVerifier} / {@link createJwksVerifier}
 * return: one object, one cached remote key set, both the §10 access-token
 * path and the §12.4 ID-token path. §12 forbids a second verifier.
 */
export interface JwksVerifier extends Verifier, IdTokenVerifier {}

/**
 * Build a verifier bound to `{baseUrl}/oauth2/jwks`.
 *
 * `jose` is loaded lazily via dynamic `import()` (Pitfall 1 — CJS-safe); the
 * remote JWKS itself is fetched/cached lazily by {@link JwksCache}, not
 * eagerly here.
 *
 * For the relying-party (§12) flow use {@link createJwksVerifier} with the
 * `jwks_uri` the discovery document advertises instead of hardcoding
 * {@link JWKS_PATH} — §12.3 rule 6 requires reading the URI from the document.
 */
export function createVerifier(baseUrl: string, tlsOptions?: JwksTlsOptions): JwksVerifier {
  return createJwksVerifier(`${baseUrl}${JWKS_PATH}`, tlsOptions);
}

/**
 * Build a verifier bound to an explicit, absolute JWKS URI — the `jwks_uri`
 * value taken from the OIDC discovery document (CONTRACT.md §12.3 rule 6).
 *
 * Identical machinery to {@link createVerifier}: one lazily-resolved
 * key-set cache per verifier instance, shared by
 * `verifyAccessToken` and `verifyIdToken`.
 *
 * `tlsOptions` (Node only) is the {@link JwksTlsOptions} the key-set fetch
 * presents — pass the client's `customCa` / client identity so a private-CA
 * server's JWKS is reachable (#175). Omitted, the platform defaults apply.
 * A client identity (`cert`/`key`) given here is presented to WHATEVER origin
 * `jwksUri` names; the SDK's own callers withhold it from a `jwks_uri` on a
 * different origin than the client's base URL, a direct caller must do the same.
 */
export function createJwksVerifier(jwksUri: string, tlsOptions?: JwksTlsOptions): JwksVerifier {
  assertSecureUrl('jwksUri', jwksUri);
  // Lazily-resolved singleton so repeated verifyAccessToken() calls reuse
  // one cache instead of rebuilding it per call.
  //
  // D-08/D-09 (single-flight, PERF-03): a concurrent burst against a cold
  // cache, or of unknown `kid`s, collapses to ONE network fetch: `JwksCache`
  // shares its in-flight fetch between callers and allows one attempt per
  // cooldown window. Proven by `test/node/jwks.test.ts`'s "collapses N
  // concurrent verifyAccessToken calls ... to exactly one JWKS fetch" test.
  let jwksPromise: Promise<JwksCache> | null = null;

  async function getJwks(): Promise<JwksCache['getKey']> {
    if (!jwksPromise) {
      jwksPromise = import('jose').then((jose) => new JwksCache(jwksUri, jose, tlsOptions));
    }
    return (await jwksPromise).getKey;
  }

  return {
    async verifyAccessToken(
      token: string,
      expectations: AccessTokenExpectations,
      proofs: PresentedProofs = {},
    ): Promise<AxiamClaims> {
      // §10.1 "Rule 6 at start-up": this is a guard entry point, so a missing
      // audience policy is a configuration error, raised before the token is read.
      const audiences = assertAudiencePolicy(expectations, 'verifyAccessToken');
      const { jwtVerify } = await import('jose');

      // §10.1 rules 10 and 12 (contract 1.68; N14) — read from the header
      // BEFORE any key lookup. Rule 12: a token with no `kid` is refused here,
      // because jose's remote key set would otherwise select "the only key in
      // the set" for it — and AXIAM's purpose tokens (MFA challenge, MFA setup,
      // WebAuthn state) carry no `kid` while being signed with the
      // access-token key (the logout token carries one from contract 1.69). Rule 10: a present `typ` must be
      // `at+jwt`. Both are access-token-path rules only; `verifyIdToken` below
      // and the logout-token path apply their own.
      assertAccessTokenHeader(token);

      const jwks = await getJwks();
      // §10.1 rule 1: explicit algorithm allowlist — never trust the token's
      // own `alg` header; defense against algorithm-confusion attacks
      // (T-17-14). jose checks this against the JWS protected header BEFORE
      // it calls the remote-key-set resolver, so `alg: none` and an HS256
      // token carrying our EdDSA `kid` both die without a key lookup.
      //
      // §10.1 rule 2: `requiredClaims: ['exp']` is load-bearing and NOT a
      // jose default — jose validates `exp` only `if (payload.exp !==
      // undefined)`, so a token minted with no `exp` at all (a permanent
      // credential) would otherwise verify. This is precisely the SEC-080
      // defect. A present-but-non-numeric `exp` is rejected by jose's own
      // `"exp" claim must be a number` check.
      //
      // §10.1 rules 5/6: `issuer`/`audience` are passed ONLY when configured
      // — supplying them also makes jose require the corresponding claim to
      // be present, which is the intended fail-closed behaviour; omitting
      // them means no check, per the conditional wording of the rules.
      //
      // §10.1 rules 3/7: jose honours `nbf` when present; `clockTolerance`
      // bounds both the `exp` and the `nbf` comparison.
      const { payload } = await jwtVerify(token, jwks, {
        algorithms: [...ACCEPTED_TOKEN_ALGS],
        requiredClaims: ['exp'],
        clockTolerance: CLOCK_SKEW_LEEWAY_SEC,
        ...(expectations.expectedIssuer !== undefined
          ? { issuer: expectations.expectedIssuer }
          : {}),
        ...(audiences.length > 0 ? { audience: audiences } : {}),
      });

      // §10.1 rule 4 — the tenant assertion, which no JWT library can do for
      // us: `tenant_id` is an AXIAM claim, and the JWKS trust anchor is
      // organization-wide. Fails closed on all three failure shapes: no
      // configured tenant, an absent/ill-typed claim, and a mismatch.
      // "Nothing to compare against, so nothing to check" is the SEC-080
      // defect, not a pass.
      assertTenantClaim(payload.tenant_id, expectations.expectedTenantId);

      // §10.1 rule 11 (contract 1.68; N14): a claim set carrying `purpose` is
      // a purpose token, never an access token — whatever its value (`null`
      // included) and whatever `typ` said. Read off the verified payload
      // itself, not a claims model that might drop unknown members.
      assertNoPurposeClaim(payload);

      // §10.1 rules 2 and 13.
      assertTimeClaims(payload);
      assertSubject(payload);

      // §10.1 rule 14: a permission token is not a sign-in.
      assertPermissionToken(payload, expectations.acceptPermissionTokens);

      const claims = payload as unknown as AxiamClaims;

      // §10.1 rule 9 (contract 1.51 fix). This entry point is the SDK's
      // documented guard — its own `verifySignatureOnlyUnchecked` doc says so
      // — so it must not accept a `cnf`-bound token as an ordinary bearer
      // credential just because it was handed no evidence. `proofs` defaults
      // to `{}` (no evidence), which is exactly the "reject" row of rule 9's
      // table for a bound token; an unbound token is unaffected. Reuses
      // `verifyTokenBinding` rather than duplicating it, so this entry point
      // and `authenticateRequest`/a hand-rolled guard can never disagree
      // about whether a token is a bearer token.
      verifyTokenBinding(claims, proofs);

      return claims;
    },

    async verifySignatureOnlyUnchecked(token: string): Promise<AxiamClaims> {
      const { jwtVerify } = await import('jose');
      const jwks = await getJwks();
      // Signature + algorithm pinning ONLY — see the interface docs. No
      // `requiredClaims`, no `clockTolerance`, and deliberately no tenant
      // assertion. `jose` still refuses an *expired* token here because its
      // `exp` check is unconditional when the claim is present; a token with
      // no `exp` at all is accepted, which is exactly why this entry point
      // must never guard a route.
      const { payload } = await jwtVerify(token, jwks, { algorithms: [...ACCEPTED_TOKEN_ALGS] });
      assertTimeClaims(payload);
      return payload as unknown as AxiamClaims;
    },

    async verifyIdToken(token: string, expectations: IdTokenExpectations): Promise<IdTokenClaims> {
      const { decodeProtectedHeader, jwtVerify } = await import('jose');

      // §12.4 rule 1 — read `alg` from the header and reject anything but
      // EdDSA BEFORE touching the JWKS or the signature. A malformed token
      // (not three base64url segments) cannot even yield a header, which is
      // itself an `invalid_alg` failure: no algorithm was assertable.
      let header: { alg?: string; kid?: string };
      try {
        header = decodeProtectedHeader(token);
      } catch {
        throw idTokenAuthError('invalid_alg', 'token is not a well-formed JWS');
      }
      assertIdTokenAlg(header.alg);

      // §12.4 rule 2 — a token with no `kid` is rejected outright: there is
      // no key to select, and guessing "the only key" would defeat rotation.
      if (!header.kid) {
        throw idTokenAuthError('unknown_kid', 'token carries no kid header');
      }

      const jwks = await getJwks();
      const skew = resolveClockSkewSec(expectations.clockSkewSec);
      let claims: IdTokenClaims;
      try {
        // `algorithms` is passed again (belt and braces with rule 1) so jose
        // can never be talked into another algorithm either. `clockTolerance`
        // keeps jose's own exp/nbf checks aligned with rule 5's bound; the
        // explicit re-checks in checkIdTokenClaims cover iat and give each
        // failure its own reason code.
        const { payload } = await jwtVerify(token, jwks, {
          algorithms: [...ACCEPTED_TOKEN_ALGS],
          clockTolerance: skew,
        });
        claims = payload as unknown as IdTokenClaims;
      } catch (err) {
        throw mapJoseVerifyError(err);
      }
      return checkIdTokenClaims(claims, { ...expectations, clockSkewSec: skew });
    },
  };
}

/**
 * §10.1 "Time claims": an `exp` of `1e300` would be a permanent credential. `jose` compares with
 * the current whole second, so a fractional `exp` is rounded down and `nbf` up here.
 */
function assertTimeClaims(payload: object, clockSkewSec = CLOCK_SKEW_LEEWAY_SEC): void {
  if (!hasValidTimeClaims(payload)) {
    throw new AuthError('token carries an exp, nbf or iat that is not a valid time (CONTRACT.md §10.1)', 'token_expired');
  }
  const { exp, nbf } = payload as { exp?: number; nbf?: number };
  const now = Math.floor(Date.now() / 1000);
  if (exp !== undefined && Math.floor(exp) + clockSkewSec <= now) {
    throw new AuthError('token has expired', 'token_expired');
  }
  if (nbf !== undefined && Math.ceil(nbf) - clockSkewSec > now) {
    throw new AuthError('token is not yet valid', 'token_expired');
  }
}

/**
 * CONTRACT.md §10.1 rules 10 and 12 (contract 1.68; N14) — the header half of
 * "this token is an access token": the JOSE header MUST carry a non-empty
 * `kid` (no single-key fallback), and a `typ` that is present MUST satisfy
 * {@link isAccessTokenTyp}.
 *
 * Exported so the §10 guard (`authenticateRequest`) re-asserts it on its own
 * side, as it does rule 4, without trusting a caller-supplied {@link Verifier}
 * to have applied it. Decodes the header without verifying anything else.
 *
 * @throws AuthError when the token is not a three-segment JWS with a JSON
 * header, carries no `kid`, or carries a `typ` other than `at+jwt`.
 */
export function assertAccessTokenHeader(token: string): void {
  let header: { kid?: unknown; typ?: unknown };
  try {
    const segments = token.split('.');
    if (segments.length !== 3) {
      throw new Error('not three segments');
    }
    const parsed: unknown = JSON.parse(Buffer.from(segments[0], 'base64url').toString('utf8'));
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('header is not an object');
    }
    header = parsed as { kid?: unknown; typ?: unknown };
  } catch {
    throw new AuthError('access token is not a well-formed JWS');
  }
  if (typeof header.kid !== 'string' || header.kid.length === 0) {
    throw new AuthError('access token carries no kid header (CONTRACT.md §10.1 rule 12)');
  }
  if (header.typ !== undefined && !isAccessTokenTyp(header.typ)) {
    throw new AuthError('token typ is not at+jwt: not an access token (CONTRACT.md §10.1 rule 10)');
  }
}

/**
 * CONTRACT.md §10.1 rule 11 (contract 1.68; N14): a claim set carrying a
 * `purpose` member is a purpose token (MFA challenge, MFA setup, WebAuthn
 * state), never an access token — whatever the value, `null` included, and
 * whatever `typ` said. Pass the verified payload itself, not a claims model
 * that may drop unknown members.
 *
 * @throws AuthError when `payload` has an own `purpose` member.
 */
export function assertNoPurposeClaim(payload: object): void {
  if (Object.prototype.hasOwnProperty.call(payload, 'purpose')) {
    throw new AuthError('token carries a purpose claim: not an access token (CONTRACT.md §10.1 rule 11)');
  }
}

/**
 * CONTRACT.md §10.1 rule 10 (contract 1.68): whether a JOSE `typ` names an
 * access token — `at+jwt` (RFC 9068 §2.1), compared ASCII case-insensitively,
 * with or without the `application/` media-type prefix (RFC 7515 §4.1.9),
 * exactly as the server compares it. A non-string `typ` is not one.
 */
export function isAccessTokenTyp(typ: unknown): boolean {
  if (typeof typ !== 'string') {
    return false;
  }
  const lower = typ.toLowerCase();
  return lower === 'at+jwt' || lower === 'application/at+jwt';
}

/**
 * CONTRACT.md §10.1 rule 4 — assert the token's `tenant_id` claim against the
 * tenant the relying party is configured for.
 *
 * Exported so the §10 middleware can re-assert it on the guard side, where it
 * cannot be bypassed by a caller-supplied {@link Verifier} implementation
 * that ignores its expectations.
 *
 * @param claim - the raw `tenant_id` claim value off the verified payload.
 * @param expected - the configured tenant.
 * @throws AuthError when no tenant is configured, when the claim is absent or
 * not a non-empty string, or when the two differ.
 */
export function assertTenantClaim(claim: unknown, expected: string | undefined): void {
  if (typeof expected !== 'string' || expected === '') {
    throw new AuthError(
      'no configured tenant to verify the token against; refusing the request ' +
        '(CONTRACT.md §10.1 rule 4 fails closed)',
    );
  }
  if (typeof claim !== 'string' || claim === '') {
    throw new AuthError('invalid tenant_id claim');
  }
  if (claim !== expected) {
    warnOnceIfComparandLooksLikeASlug(claim, expected);
    throw new AuthError('token tenant_id does not match configured tenant');
  }
}

/** Canonical 8-4-4-4-12 hex UUID shape. Shape only — no version/variant check. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Latches {@link warnOnceIfComparandLooksLikeASlug} to one emission per process. */
let slugComparandWarned = false;

/**
 * Test seam: reset the once-per-process latch so each test observes its own
 * behaviour rather than a previous test's.
 *
 * @internal
 */
export function resetTenantComparandWarningForTests(): void {
  slugComparandWarned = false;
}

/**
 * Name the slug-vs-UUID misconfiguration explicitly (§13.4 observation 6).
 *
 * AXIAM access tokens carry the tenant **UUID** in `tenant_id`, but this SDK's
 * client is commonly configured with a tenant **slug**. A guard handed that slug
 * rejects 100% of traffic — fail-closed and safe, but it presents as "every
 * token is invalid" with nothing pointing at the cause, which is a miserable
 * thing to debug.
 *
 * Deliberately: emitted **once per process**, so it is a configuration
 * diagnostic and not a log-flood sink an attacker can drive with bad tokens;
 * keyed on the **shape of the operator-configured value**, never on anything a
 * caller supplies, so it cannot be triggered on demand; and emitted **after**
 * the rejection is decided, so it only ever explains a failure and the
 * verification outcome is byte-for-byte unchanged.
 *
 * A UUID-vs-UUID mismatch is a genuine cross-tenant rejection and stays silent.
 */
function warnOnceIfComparandLooksLikeASlug(claim: string, expected: string): void {
  if (slugComparandWarned) return;
  if (!UUID_RE.test(claim) || UUID_RE.test(expected)) return;

  slugComparandWarned = true;
  // eslint-disable-next-line no-console
  console.warn(
    `AXIAM: the tenant this guard was configured with ("${expected}") is not a UUID, ` +
      'but access tokens carry the tenant UUID in their `tenant_id` claim, so this guard ' +
      'will reject every request. Configure it with the tenant UUID, not the slug. ' +
      '(CONTRACT.md §10.1 rule 4; logged once per process, and it does not affect the ' +
      'rejection itself.)',
  );
}

/**
 * Translate a `jose` verification failure into the §12.3 reason-code
 * vocabulary. jose's error `code` strings are stable public API
 * (`ERR_JWKS_NO_MATCHING_KEY`, `ERR_JWT_EXPIRED`, …); anything unrecognized
 * degrades to `invalid_signature`, the safest catch-all — an unclassifiable
 * verification failure is never treated as success.
 */
function mapJoseVerifyError(err: unknown): AuthError {
  const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code: unknown }).code) : '';
  switch (code) {
    case 'ERR_JWKS_NO_MATCHING_KEY':
      // `JwksCache` has already performed its single re-fetch-then-fail step
      // here (one refresh per cooldown window on an unmatched kid) — exactly
      // the §12.4 rule 2 / §10 policy.
      return idTokenAuthError('unknown_kid', 'no JWKS key matches the token kid');
    case 'ERR_JWT_EXPIRED':
      return idTokenAuthError('token_expired', 'exp is in the past');
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED':
      return idTokenAuthError('token_expired', 'a time-based claim (nbf/iat) is not yet valid');
    default:
      return idTokenAuthError('invalid_signature', 'signature verification failed');
  }
}
