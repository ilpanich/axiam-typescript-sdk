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

import type { AxiosRequestConfig, AxiosResponse } from 'axios';
import { CookieJar } from 'tough-cookie';
import type { AxiamClientOptions } from '../core/index.js';
import {
  buildPlainNodeAgents,
  createSession,
  requireNoContent,
  resolveNodeTlsOptions,
  SharedSession,
  type Detached,
  type NodeTlsOptions,
  type SessionRequestMarks,
} from '../rest/session.js';
import { AxiamClient } from '../rest/client.js';
import { installResponseCommitInterceptor } from '../rest/interceptors.js';
import {
  ACCESS_COOKIE,
  CSRF_COOKIE,
  createJar,
  REFRESH_COOKIE,
  wrapAxios,
} from './cookieJar.js';
import { AuthError } from '../core/errors.js';
import { trimTrailingSlashes } from '../core/url.js';
import { TokenManager } from './tokenManager.js';
import { createVerifier, type Verifier } from './jwks.js';

const LOGOUT_PATH = '/api/v1/auth/logout';
const REFRESH_PATH = '/api/v1/auth/refresh';

/** Whether an access token is held and, where it says when it expires, has not. */
function isLive(token: string | undefined): boolean {
  if (token === undefined) return false;
  try {
    const claims = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { exp?: unknown };
    return typeof claims.exp !== 'number' || claims.exp * 1000 > Date.now();
  } catch {
    return true;
  }
}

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
    // Here and not only with the client's interceptors: an `OidcClient` may use the session alone,
    // and its agents no longer store what a response sets.
    installResponseCommitInterceptor(this.axios, this);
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
   * jar-free agents with the jar's cookies set by hand, and its cookies enter the jar only if no
   * login, logout or close has happened since it was sent (§9 rule 8).
   */
  override doRefresh = async (headers?: Record<string, string>): Promise<void> => {
    const epoch = this.credentialEpoch;
    const url = this.#url(REFRESH_PATH);
    const cookie = await this.#jar.getCookieString(url);
    this.requireCurrent(epoch);
    const wire = this.#postRefresh(this.buildRefreshBody(), {
      ...headers,
      ...(cookie ? { Cookie: cookie } : {}),
    });
    let setCookie: string[];
    try {
      setCookie = await this.trackRefresh(wire);
    } catch (err) {
      this.requireCurrent(epoch);
      throw err;
    }
    this.requireCurrent(epoch);
    this.#store(this.#jar, setCookie, url);
    this.noteRenewal();
    // §17.1 rule 9: a successful refresh clears the memo too.
    this.decisionMemo.clear();
    this.#syncFromJar();
  };

  async #postRefresh(
    body: Record<string, string>,
    headers: Record<string, string>,
    marks: { axiamDetached?: true } = {},
  ): Promise<string[]> {
    const response = await this.axios.post(REFRESH_PATH, body, {
      ...this.noCredentialsConfig(),
      ...this.deadlineConfig(),
      headers,
      ...marks,
    } as AxiosRequestConfig);
    return response.headers['set-cookie'] ?? [];
  }

  #url(path: string): string {
    return new URL(`${trimTrailingSlashes(this.baseUrl)}${path}`).toString();
  }

  /** The URL a request's or response's cookies are scoped by. */
  #urlOf(config: AxiosRequestConfig): string {
    const url = config.url ?? '';
    return /^https?:\/\//i.test(url) ? url : this.#url(url);
  }

  #store(jar: CookieJar, setCookie: string[], url: string): void {
    for (const header of setCookie) {
      jar.setCookieSync(header, url, { ignoreError: true });
    }
  }

  protected override get refusesRefreshWhileSigningIn(): boolean {
    return false;
  }

  override storeResponseCookies(epoch: number, response: AxiosResponse): void {
    const setCookie = response.headers['set-cookie'];
    if (!setCookie || epoch !== this.credentialEpoch || this.closed) return;
    this.#store(this.#jar, setCookie, this.#urlOf(response.config));
    const csrf = this.#cookie(this.#jar, this.baseUrl, CSRF_COOKIE);
    if (csrf !== undefined) this.csrfToken = csrf;
  }

  override get ownsCookies(): boolean {
    return true;
  }

  override withholdSession(config: AxiosRequestConfig): void {
    // A sign-in that already chose the jar-free agents sends no cookie at all.
    if (this.isForeignHost(config.url) || config.httpsAgent !== this.axios.defaults.httpsAgent) return;
    const cookies = this.#jar
      .getCookiesSync(this.#urlOf(config))
      .filter((c) => !isSessionCookie(c.key))
      .map((c) => c.cookieString());
    Object.assign(config, this.noCredentialsConfig());
    if (cookies.length > 0) config.headers = Object.assign(config.headers ?? {}, { Cookie: cookies.join('; ') });
  }

  override attachPinned(config: AxiosRequestConfig & SessionRequestMarks): void {
    super.attachPinned(config);
    if (this.bearerToken !== undefined || this.isForeignHost(config.url)) return;
    // The agent would read the jar later, when another session may be in it.
    const cookies = this.#jar.getCookieStringSync(this.#urlOf(config));
    Object.assign(config, this.noCredentialsConfig());
    config.headers = Object.assign(config.headers ?? {}, { Cookie: cookies });
  }

  protected override adoptCookies(response: AxiosResponse): void {
    const url = this.#urlOf(response.config);
    const setCookie = response.headers['set-cookie'] ?? [];
    const received = createJar();
    this.#store(received, setCookie, url);
    const access = this.#cookie(received, this.baseUrl, ACCESS_COOKIE);
    // A sign-in without its session cookie is none: nothing changes.
    if (access === undefined) {
      throw new AuthError('server response did not set the axiam_access cookie');
    }
    // One session is replaced by another: nothing of the previous one's cookies stays.
    for (const cookie of this.#jar.serializeSync()?.cookies ?? []) {
      const name = cookie.key as string;
      if (isSessionCookie(name)) {
        this.#jar.store.removeCookie(cookie.domain as string, cookie.path as string, name, () => undefined);
      }
    }
    this.#store(this.#jar, setCookie, url);
    this.csrfToken = this.#cookie(this.#jar, this.baseUrl, CSRF_COOKIE);
    this.tokenManager.setCached(access);
    this.adoptIdentity((response.data as { user?: Parameters<SharedSession['adoptIdentity']>[0] }).user);
    this.#resolveIdentifiersFromToken();
  }

  /**
   * Bring the cached access token, the identifiers and the CSRF token in line with the jar, in one
   * step, so that all of them are of the session held now.
   */
  #syncFromJar(): void {
    this.tokenManager.setCached(this.#cookie(this.#jar, this.baseUrl, ACCESS_COOKIE));
    // D-14: the UUIDs refresh() supplies come from the access token, which may carry new ones.
    this.#resolveIdentifiersFromToken();
    // CR-01: the next state-changing request forwards the jar's current CSRF token.
    this.csrfToken = this.#cookie(this.#jar, this.baseUrl, CSRF_COOKIE);
  }

  #cookie(jar: CookieJar, url: string, name: string): string | undefined {
    return jar.getCookiesSync(url).find((c) => c.key === name)?.value;
  }

  /** @internal */
  override accessGone(): boolean {
    return !isLive(this.#cookie(this.#jar, this.baseUrl, ACCESS_COOKIE));
  }

  protected override detachCredentials(
    inflight: Promise<string[]> | undefined,
    actingHeaders: Record<string, string> | undefined,
  ): Detached {
    const jar = this.#jar.cloneSync();
    if (!jar) throw new AuthError('the cookie jar could not be copied');
    const logoutUrl = this.#url(LOGOUT_PATH);
    const refreshUrl = this.#url(REFRESH_PATH);
    const body = this.buildRefreshBody();
    let csrf = this.csrfToken;
    const headersFor = (url: string): Record<string, string> => {
      return {
        ...actingHeaders,
        Cookie: jar.getCookieStringSync(url),
        ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      };
    };
    return {
      inflight,
      canSend: () => isLive(this.#cookie(jar, this.baseUrl, ACCESS_COOKIE)),
      canRefresh: () => this.#cookie(jar, refreshUrl, REFRESH_COOKIE) !== undefined,
      absorb: (setCookie) => {
        this.#store(jar, setCookie, refreshUrl);
        csrf = this.#cookie(jar, this.baseUrl, CSRF_COOKIE) ?? csrf;
      },
      refresh: () => this.#postRefresh(body, headersFor(refreshUrl), { axiamDetached: true }),
      send: async () => {
        requireNoContent(
          await this.axios.post(LOGOUT_PATH, {}, {
            ...this.noCredentialsConfig(),
            ...this.deadlineConfig(),
            headers: headersFor(logoutUrl),
            axiamDetached: true,
          } as AxiosRequestConfig),
        );
      },
    };
  }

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
   * `session.csrfToken`.
   */
  onAuthenticated = (): Promise<void> => {
    this.#syncFromJar();
    return Promise.resolve();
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
}

const isSessionCookie = (name: string): boolean =>
  name === ACCESS_COOKIE || name === REFRESH_COOKIE || name === CSRF_COOKIE;

/** `jar` for a cookie agent that must not store by itself. */
function sendingOnly(jar: CookieJar): CookieJar {
  return {
    store: jar.store,
    getCookiesSync: (url: string) => jar.getCookiesSync(url),
    setCookieSync: () => undefined,
  } as unknown as CookieJar;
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
  // The agents only send the jar's cookies. What a response sets is stored by the session, once it
  // has decided that the response belongs to the current one (§9 rule 10).
  wrapAxios(base.axios, sendingOnly(jar), tlsOptions);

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
