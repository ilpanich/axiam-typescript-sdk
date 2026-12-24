// createNodeSession — extends the 17-02 SharedSession with the Node
// persona's auth internals (D-13).
//
// Builds the same REST SharedSession the browser persona uses, then swaps
// in a tough-cookie jar (via wrapAxios) so httpOnly Set-Cookie tokens
// persist, and attaches a TokenManager + JWKS verifier. This is the ONE
// shared session object gRPC (interceptor.ts/callWithRefresh.ts) and REST
// both operate on — the single-flight refresh guard (`session.refreshGuard`,
// a per-session instance created in the SharedSession constructor, CR-02)
// is therefore transparently shared across both transports FOR THIS
// SESSION ONLY, since both call it with an equivalent `POST
// /api/v1/auth/refresh` closure. A different NodeSession/SharedSession
// instance gets its own independent guard — refreshes never cross-wire
// between sessions.

import type { AxiosRequestConfig } from 'axios';
import type { CookieJar } from 'tough-cookie';
import type { AxiamClientOptions } from '../core/index.js';
import {
  buildPlainNodeAgents,
  createSession,
  resolveNodeTlsOptions,
  SharedSession,
  type NodeTlsOptions,
} from '../rest/session.js';
import { AxiamClient } from '../rest/client.js';
import { CSRF_COOKIE, createJar, extractCookieValue, wrapAxios } from './cookieJar.js';
import { TokenManager } from './tokenManager.js';
import { createVerifier, type Verifier } from './jwks.js';

/** Node-only {@link SharedSession} adding a {@link TokenManager} and a JWKS {@link Verifier} for local (offline) access-token verification. */
export class NodeSession extends SharedSession {
  /** Manages the access/refresh token pair backing this session. */
  readonly tokenManager: TokenManager;
  /** Local JWKS verifier for validating access tokens without a server round-trip. */
  readonly jwksVerifier: Verifier;
  readonly #jar: CookieJar;
  readonly #tlsOptions: NodeTlsOptions | undefined;
  #plainAgents: { httpAgent: unknown; httpsAgent: unknown } | undefined;

  constructor(
    options: AxiamClientOptions,
    base: SharedSession,
    tokenManager: TokenManager,
    jwksVerifier: Verifier,
    jar: CookieJar,
    tlsOptions?: NodeTlsOptions,
  ) {
    super(options, base.axios, base.tenantHeaderValue);
    this.tokenManager = tokenManager;
    this.jwksVerifier = jwksVerifier;
    this.#jar = jar;
    this.#tlsOptions = tlsOptions;
  }

  /**
   * Overrides {@link SharedSession.noCredentialsConfig}: `withCredentials` is
   * a browser-XHR concept axios's Node http adapter ignores outright, so the
   * only way to keep this jar's cookies off one particular request is to
   * issue it through a different agent — one `wrapAxios` never touched.
   *
   * The pair is built once and reused (see {@link buildPlainNodeAgents}); a
   * fresh `https.Agent` per call would open a fresh TLS socket per call.
   */
  noCredentialsConfig(): AxiosRequestConfig {
    this.#plainAgents ??= buildPlainNodeAgents(this.#tlsOptions);
    return {
      httpAgent: this.#plainAgents.httpAgent,
      httpsAgent: this.#plainAgents.httpsAgent,
      withCredentials: false,
    };
  }

  /**
   * Overrides {@link SharedSession.oauth2RequestConfig}: under Node the
   * jar-free agent pair of {@link noCredentialsConfig} is what withholds the
   * cookies; the browser's fetch adapter (`credentials: 'omit'`) is not used.
   */
  oauth2RequestConfig(): AxiosRequestConfig {
    return this.noCredentialsConfig();
  }

  /**
   * The `POST /api/v1/auth/refresh` call of this session's one shared refresh. It goes out on the
   * jar-free agents with the jar's cookies set by hand: the cookie agent stores `Set-Cookie` as
   * soon as a response arrives, and this one may turn out to be late (§9 rule 8). Its cookies
   * enter the jar only if no login, logout or close has happened since it was sent.
   */
  override doRefresh = async (headers?: Record<string, string>): Promise<void> => {
    const epoch = this.credentialEpoch;
    const url = new URL(`${this.baseUrl.replace(/\/+$/, '')}/api/v1/auth/refresh`).toString();
    const cookie = await this.#jar.getCookieString(url);
    this.requireCurrent(epoch);
    let setCookie: string[];
    try {
      const response = await this.axios.post('/api/v1/auth/refresh', this.buildRefreshBody(), {
        ...this.noCredentialsConfig(),
        headers: { ...headers, ...(cookie ? { Cookie: cookie } : {}) },
      });
      setCookie = response.headers['set-cookie'] ?? [];
    } catch (err) {
      this.requireCurrent(epoch);
      throw err;
    }
    this.requireCurrent(epoch);
    for (const header of setCookie) {
      this.#jar.setCookieSync(header, url, { ignoreError: true });
    }
    await this.tokenManager.syncFromJar();
    // A rotated access token may carry a new tenant_id/org_id — keep the
    // resolved refresh identifiers current for the next refresh.
    this.#resolveIdentifiersFromToken();
    // The refresh response may rotate the axiam_csrf cookie — resync
    // session.csrfToken from the jar so the next state-changing request
    // still forwards a valid X-CSRF-Token (CR-01).
    await this.#syncCsrfFromJar();
  };

  protected override async settleRefresh(): Promise<void> {}

  override forgetCredentials(): void {
    super.forgetCredentials();
    this.#jar.removeAllCookiesSync();
    this.tokenManager.clear();
  }

  /**
   * Session-level hook (CR-01, D-05) invoked by rest/auth.ts after a
   * successful login()/verifyMfa(). Refreshes the cached access token (so
   * the gRPC interceptor's synchronous fast-path is current immediately
   * after login) and reads the `axiam_csrf` cookie out of the jar into
   * `session.csrfToken`, mirroring TokenManager.syncFromJar()'s pattern.
   */
  onAuthenticated = async (): Promise<void> => {
    await this.tokenManager.syncFromJar();
    // D-14: resolve the authoritative tenant_id/org_id UUIDs from the freshly
    // issued access token so refresh() can supply them (RefreshRequest needs
    // the UUID form, and the client may have been constructed with slugs).
    this.#resolveIdentifiersFromToken();
    await this.#syncCsrfFromJar();
  };

  /**
   * Populate `resolvedTenantId`/`resolvedOrgId` from the cached access token's
   * claims when present, leaving any UUID resolved from construction options in
   * place otherwise. Best-effort and unverified (see
   * TokenManager.claimsFromCachedToken) — used purely to build the refresh body.
   */
  #resolveIdentifiersFromToken(): void {
    const { tenantId, orgId } = this.tokenManager.claimsFromCachedToken();
    if (tenantId) {
      this.resolvedTenantId = tenantId;
      this.tokenManager.setTenantId(tenantId);
    }
    if (orgId) {
      this.resolvedOrgId = orgId;
    }
  }

  async #syncCsrfFromJar(): Promise<void> {
    this.csrfToken = await extractCookieValue(this.#jar, this.baseUrl, CSRF_COOKIE);
  }
}

/** Build the Node persona's session: REST SharedSession + cookie jar + TokenManager + JWKS verifier. */
export function createNodeSession(options: AxiamClientOptions): NodeSession {
  const base = createSession(options);
  const jar = createJar();
  const tlsOptions = resolveNodeTlsOptions(options);
  // Hand the §6/§6.1 TLS material to the jar-aware agent. createSession's own
  // `https.Agent` is unusable here — a cookie agent must own the socket — so
  // this is the ONLY place a customCa or client certificate reaches the wire
  // under the Node persona. See wrapAxios' doc comment.
  wrapAxios(base.axios, jar, tlsOptions);

  const tokenManager = new TokenManager(jar, options.baseUrl, base.tenantHeaderValue);
  const jwksVerifier = createVerifier(options.baseUrl, tlsOptions);

  return new NodeSession(options, base, tokenManager, jwksVerifier, jar, tlsOptions);
}

/**
 * Build an `AxiamClient` wired to the Node persona (SDK-Q05). This is the Node
 * counterpart to `new AxiamClient(options)` (which builds the browser
 * `SharedSession` with no cookie jar): it constructs a `NodeSession`
 * (tough-cookie jar + CSRF/refresh token sync) and adopts it via the
 * `AxiamClient` session-injection constructor, so httpOnly `Set-Cookie` tokens
 * from login/refresh persist and every post-login REST call authenticates
 * correctly under Node.
 *
 * Lives in this Node-only module (reachable via the `axiam-sdk/node` and
 * `axiam-sdk/grpc` subpaths) rather than in the browser-safe `axiam-sdk/rest`
 * entry, so browser bundles never pull in tough-cookie/jose/node:https (SC#1).
 * The returned client shares the single session with any `AuthzGrpcClient`
 * built from the same `NodeSession`.
 */
export function createNodeClient(options: AxiamClientOptions): AxiamClient {
  return new AxiamClient(options, createNodeSession(options));
}
