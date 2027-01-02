// SharedSession — the object other transports (Node persona 17-03, middleware
// 17-05) attach gRPC/JWKS/middleware state to (D-13).
//
// Holds: the axios instance, the tenant header value (computed once at
// construction), a mutable csrfToken store, the base URL, and a per-instance
// single-flight refresh guard (CR-02: NOT the module-level default guard —
// each SharedSession gets its own via createRefreshGuard(), so two
// independent AxiamClient/NodeSession instances never cross-wire refreshes).
// One login() drives all transports for a given session.

import { assertSecureUrl } from '../core/url.js';
import axios, { type AxiosInstance, type AxiosRequestConfig, type AxiosResponse } from 'axios';
import { AuthError, NetworkError } from '../core/errors.js';
import type { SessionRefreshGuard } from '../core/singleFlightRefresh.js';
import type { AxiamClientOptions, ClientIdentity, RefreshGuard, Sensitive } from '../core/index.js';
import {
  CERT_PEM_MARKER,
  createRefreshGuard,
  DecisionMemo,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_REQUEST_TIMEOUT_MS,
  resolveClientIdentity,
  TelemetryDispatcher,
  TelemetryReporter,
} from '../core/index.js';
import { nodeTlsAvailable, pqEcdhCurve, recordNegotiatedGroup, registerSdkAgent, sdkTlsOptions } from './pqKex.js';

const PEM_MARKER = CERT_PEM_MARKER;

const LOGOUT_PATH = '/api/v1/auth/logout';
const REFRESH_PATH = '/api/v1/auth/refresh';

/** One sign-in in progress (§9 rule 10): what it needs to be adopted, or refused. @internal */
export interface SignIn {
  /** How often the session had been ended (logout, close) when the sign-in began. */
  readonly ended: number;
  /** Its place in the order sign-ins were started. */
  readonly started: number;
}

/** Request-config members by which the session marks its own requests. @internal */
export interface SessionRequestMarks {
  /** The sign-in this request completes; its answer is adopted whole, or not at all. */
  axiamSignIn?: SignIn & { readonly needs: string };
  /** An earlier request of a sign-in: like it, it carries nothing of the previous session. */
  axiamSignInStart?: boolean;
  /**
   * The request carries an id taken from the session of `axiamEpoch`: it is sent only under that
   * session's credentials (CONTRACT §27.4 rule 3).
   */
  axiamPinned?: boolean;
  /** The session epoch a request belongs to. */
  axiamEpoch?: number;
  /** A logout's own request: it carries the detached credentials and stores nothing. */
  axiamDetached?: boolean;
}

/** The identifiers a sign-in's `user` object names. */
interface SignedInUser {
  tenant_id?: string;
  org_id?: string | null;
  principal_tenant_id?: string | null;
}

/** What a logout took with it (§9 rule 9). Nothing here goes back into the session. */
export interface Detached {
  /** The refresh of this session that was on the wire, if one was. */
  readonly inflight: Promise<string[]> | undefined;
  /** Whether a logout can be sent with what is held. */
  canSend(): boolean;
  /** Whether a refresh of the detached session is possible. */
  canRefresh(): boolean;
  /** Take a private refresh's cookies, for this logout only. */
  absorb(setCookie: string[]): void;
  /** The one private refresh. */
  refresh(): Promise<string[]>;
  /** `POST /api/v1/auth/logout`. */
  send(): Promise<void>;
}

/** Only a `204` says that the session ended (§9 rule 9). @internal */
export function requireNoContent(response: AxiosResponse): void {
  if (response.status !== 204) {
    throw new NetworkError(`the logout was answered ${response.status} instead of 204`);
  }
}

/** Whether `err` is the server's `401`, mapped by the interceptor or not. */
function isUnauthorized(err: unknown): boolean {
  if (err instanceof AuthError) return true;
  return (err as { response?: { status?: number } } | null)?.response?.status === 401;
}

/** The `sub` of a token this client was given, lower-cased. Not a verification. */
function subjectOf(token: string): string | undefined {
  try {
    const part = (token.split('.')[1] ?? '').replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(part)) as { sub?: unknown };
    return typeof claims.sub === 'string' ? claims.sub.toLowerCase() : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The single session object every AXIAM transport (REST here, gRPC/AMQP in
 * 17-03/17-04, middleware in 17-05) attaches to. Constructed once per
 * `AxiamClient` instance.
 */
export class SharedSession {
  /** The underlying axios instance this session's requests are issued through, pre-configured with `baseUrl`, credential forwarding, and (Node) an optional custom-CA `httpsAgent`. */
  readonly axios: AxiosInstance;
  /** The AXIAM server base URL this session was constructed with (`AxiamClientOptions.baseUrl`). */
  readonly baseUrl: string;
  /** The resolved tenant identifier (`tenantSlug` or `tenantId`) injected as the `X-Tenant-ID` header on every same-origin request (§5.2). */
  readonly tenantHeaderValue: string;
  /** Configured tenant UUID (`AxiamClientOptions.tenantId`), if the client was built with the UUID form. */
  readonly tenantId: string | undefined;
  /** Configured tenant slug (`AxiamClientOptions.tenantSlug`), if the client was built with the slug form. */
  readonly tenantSlug: string | undefined;
  /** Configured organization UUID (`AxiamClientOptions.orgId`), if supplied (§5). */
  readonly orgId: string | undefined;
  /** Configured organization slug (`AxiamClientOptions.orgSlug`), if supplied (§5). */
  readonly orgSlug: string | undefined;
  /** Expected `iss` for locally-verified access tokens (§10.1 rule 5), if configured; `undefined` means no issuer check. */
  readonly expectedIssuer: string | undefined;
  /** Expected `aud` for locally-verified access tokens (§10.1 rule 6), if configured; a §10 guard needs it or {@link acceptAnyTenantAudience}. */
  readonly expectedAudience: string | readonly string[] | undefined;
  /** `AxiamClientOptions.acceptAnyTenantAudience`, read by the §10 guard. */
  readonly acceptAnyTenantAudience: boolean | undefined;
  /** `AxiamClientOptions.acceptPermissionTokens`, read by the §10 guard. */
  readonly acceptPermissionTokens: boolean | undefined;
  /**
   * True when this session was constructed with a §6.1 mTLS client identity
   * (`clientCert` + `clientKey`), and therefore presents a client certificate
   * on every request it makes.
   *
   * Read by the §12 OIDC helpers to decide whether CONTRACT.md §21.3 rule 2
   * applies: an `mtls_endpoint_aliases` entry is preferred only on a call that
   * is actually going over mutual TLS, and a session without an identity must
   * keep using the top-level endpoints.
   */
  readonly presentsClientCertificate: boolean;
  /**
   * Resolved tenant UUID used to build the `refresh` body (`RefreshRequest`
   * requires the UUID form, not a slug). Seeded from `orgId`/`tenantId` config
   * when the UUID was supplied, then updated from the access-token `tenant_id`
   * claim after each successful login/refresh (Node persona only — the browser
   * cannot read the httpOnly access-token cookie).
   */
  resolvedTenantId: string | undefined;
  /**
   * Resolved organization UUID used to build the `refresh` body. Seeded from
   * `orgId` config, then updated from the access-token `org_id` claim after a
   * successful login (Node persona). Mirrors the Rust SDK's `resolved_org_id`.
   */
  resolvedOrgId: string | undefined;
  /**
   * The tenant the signed-in principal's record *lives* in — CONTRACT.md
   * §5.2.2 — as reported by the login response.
   *
   * Distinct from `resolvedTenantId`, which is the tenant being acted on: the
   * two diverge for an organization-level principal that has selected another
   * one. Read by `opaqueEnrollmentForSelf`, which must seal a §23 record
   * against the account's own tenant rather than whichever one this client is
   * currently pointed at. `undefined` until a login completes.
   */
  resolvedPrincipalTenantId: string | undefined;
  /** Mutable CSRF token store — populated by the request/response interceptors (D-05). */
  csrfToken: string | undefined;
  #authenticated = false;
  /** Set true once a successful login/verifyMfa has completed. */
  get authenticated(): boolean {
    return this.#authenticated;
  }
  /** Signing in also ends the refusal a logout left behind. */
  set authenticated(value: boolean) {
    this.#authenticated = value;
    if (value) this.signedOut = false;
  }
  /** Set by a logout, cleared by the next sign-in: authenticated calls are refused locally. @internal */
  signedOut = false;
  // §9 rules 8 and 10: every request belongs to the session it was sent under. The epoch moves
  // at each session change: a sign-in adopted, a logout, a close.
  #credentialEpoch = 0;
  #changing = 0;
  /** How often the session was ended (logout, close): a sign-in begun before is refused. */
  #ended = 0;
  /** How many sign-ins were adopted. */
  #signIns = 0;
  // Sign-ins are ordered by their start: `#adopted` is that of the one adopted last.
  #started = 0;
  #adopted = 0;
  #renewals = 0;
  /** The session refresh on the wire, for a logout to take its result. @internal */
  protected inflightRefresh: Promise<string[]> | undefined;
  /**
   * §17 decision memo (contract 1.51: moved here from `AxiamClient` so every
   * handle sharing this session — the base client and any
   * `actingTenant(id)`/`clearActingTenant()` clone of it — shares one memo
   * rather than each getting an empty one of its own). Disabled unless
   * `decisionMemoTtlMs` was configured.
   */
  readonly decisionMemo: DecisionMemo;
  /**
   * §19 telemetry dispatcher (moved here alongside `decisionMemo`, same
   * reason). Empty unless a hook was installed.
   */
  readonly telemetry: TelemetryReporter;
  /** §16.1 disable switch (moved here alongside `decisionMemo`). Defaults to enabled. */
  readonly retryEnabled: boolean;
  /**
   * §18 shutdown flag (moved here from `AxiamClient`, contract 1.51): a
   * handle and every clone of it sharing this session close together, exactly
   * as the Rust reference's `Arc<AxiamClientInner>` closes every handle over
   * it. Set once by `AxiamClient.close()`; read by `ensureOpen()`.
   */
  closed = false;
  /**
   * Whether {@link installInterceptors} has already run for this session's
   * axios instance (contract 1.51). Guards `AxiamClient.actingTenant()` /
   * `.clearActingTenant()`, which construct a second `AxiamClient` handle
   * over this same session: without this flag that second construction would
   * install the CSRF/refresh interceptors a second time, double-running them
   * on every request. Checked and set only by `rest/client.ts`.
   *
   * @internal
   */
  interceptorsInstalled = false;
  /**
   * CONTRACT.md §5.2 / §5.2.3 (contract 1.51) — what the last completed login
   * reported about the principal's reach, when it reported anything at all.
   *
   * `undefined` until a session-establishing response has carried a user
   * object, and reset to `undefined` by `logout()` and by
   * `authenticateDevice()` (§6.1: a device token is a service-account
   * credential with no `LoginUserInfo` behind it). It is `undefined` on
   * purpose rather than a defaulted `false` — "the server did not say"
   * must not gate `AxiamClient.actingTenant()` as though the server had
   * said "not organization-level" (§5.2 rule 1: a client holding no login
   * result has nothing to gate on, so it sends the header and lets the
   * server's `403` decide).
   *
   * Shared across every handle over this session, not per-handle — the
   * principal did not change because a caller asked for a different acting
   * tenant.
   */
  principalScope:
    | {
        /** What the login response's `organizationLevel` reported. */
        organizationLevel: boolean;
        /** What the login response's `reachableTenantIds` reported, if present. `undefined` means unrestricted. */
        reachableTenantIds?: string[];
      }
    | undefined;
  /**
   * CONTRACT.md §6.1 rules 6–10 (contract 1.51) — the access token
   * `authenticateDevice()` adopted, when this session's credential is a
   * device/mTLS one rather than a cookie session.
   *
   * `undefined` is the state every session starts in and the only one
   * before contract 1.51: nothing about REST authentication changes for a
   * client that never calls `authenticateDevice()`. Once set, the request
   * interceptor installed in `createSession` sends it as
   * `Authorization: Bearer <token>` and switches this request to the
   * jar-free agent pair `noCredentialsConfig()` builds — the server reads
   * the `axiam_access` cookie **before** the `Authorization` header (rule 3
   * of the "what the plan did not anticipate" note), so a cookie left over
   * from an earlier session would otherwise silently outrank this token and
   * the request would run as that earlier session's principal. There is no
   * refresh token behind a device token (rule 6), so `installRefreshInterceptor`
   * checks this field too and never attempts one.
   *
   * Cleared by `logout()`, and by a subsequent `login()`/`verifyMfa()` that
   * establishes an ordinary cookie session on the same client.
   */
  deviceAccessToken: Sensitive<string> | undefined;

  /** The client-credentials token adopted as this session's credential. @internal */
  clientAccessToken: Sensitive<string> | undefined;

  /** The adopted bearer credential that requests carry instead of cookies, if any. */
  get bearerToken(): Sensitive<string> | undefined {
    return this.deviceAccessToken ?? this.clientAccessToken;
  }
  /**
   * Per-instance single-flight refresh guard (CR-02, D-13). Shared across
   * this session's REST and gRPC transports (rest/interceptors.ts,
   * grpc/callWithRefresh.ts both call `session.refreshGuard(...)`), but
   * NEVER shared with a different SharedSession/NodeSession instance.
   *
   * @internal SDK-internal transport wiring, not intended to be invoked
   * directly by SDK consumers — refreshes are driven automatically by the
   * response interceptor (rest) or `callWithRefresh` (grpc).
   */
  readonly refreshGuard: RefreshGuard;

  constructor(options: AxiamClientOptions, axiosInstance: AxiosInstance, tenantHeaderValue: string) {
    this.axios = axiosInstance;
    this.baseUrl = options.baseUrl;
    this.tenantHeaderValue = tenantHeaderValue;
    this.tenantId = options.tenantId;
    this.tenantSlug = options.tenantSlug;
    this.orgId = options.orgId;
    this.orgSlug = options.orgSlug;
    this.expectedIssuer = options.expectedIssuer;
    this.expectedAudience = options.expectedAudience;
    this.acceptAnyTenantAudience = options.acceptAnyTenantAudience;
    this.acceptPermissionTokens = options.acceptPermissionTokens;
    // Both halves, because §6.1 is all-or-nothing: `resolveClientIdentity`
    // rejects one without the other before this line is reached.
    this.presentsClientCertificate =
      options.clientCert !== undefined && options.clientKey !== undefined;
    registerTlsOptions(this, options);
    // Seed the resolved UUIDs from any UUID-form config so the browser persona
    // (which cannot decode the httpOnly access token) can still build a valid
    // refresh body. The Node persona later overwrites these from the
    // access-token claims (NodeSession#resolveIdentifiersFromToken).
    this.resolvedTenantId = options.tenantId;
    this.resolvedOrgId = options.orgId;
    this.refreshGuard = createRefreshGuard();
    // §17.1 rule 1: off unless the caller asked for it.
    this.decisionMemo = new DecisionMemo(options.decisionMemoTtlMs ?? 0);
    this.telemetry = new TelemetryReporter(new TelemetryDispatcher(options.telemetryHook));
    // §19.2 rule 6: a clamped setting is reported, not swallowed. Emitted once,
    // here, because construction is the only moment an operator can act on it.
    this.decisionMemo.reportClamp(options.decisionMemoTtlMs ?? 0, this.telemetry.dispatcher);
    this.retryEnabled = options.retryEnabled ?? true;
  }

  /**
   * Build the `POST /api/v1/auth/refresh` request body (§1). The server's
   * `RefreshRequest` requires both `tenant_id` and `org_id` as UUIDs, so this
   * emits the resolved UUIDs — from the access-token claims after login, or
   * from UUID-form construction options as a fallback. Fields that could not
   * be resolved are omitted (the server then answers with a clear 400), rather
   * than sending a slug where a UUID is required.
   */
  buildRefreshBody(): Record<string, string> {
    const body: Record<string, string> = {};
    if (this.resolvedTenantId) {
      body.tenant_id = this.resolvedTenantId;
    }
    if (this.resolvedOrgId) {
      body.org_id = this.resolvedOrgId;
    }
    return body;
  }

  /**
   * Build the `POST /api/v1/auth/login` request body (§1/§5). Carries the
   * configured tenant and organization identifiers (UUID or slug form) in
   * addition to the credentials — the server resolves the workspace from the
   * body, not the `X-Tenant-ID` header, and rejects a login that omits org
   * context. Undefined identifiers are omitted.
   */
  buildLoginBody(email: string, password: string): Record<string, string> {
    const body: Record<string, string> = { username_or_email: email, password };
    if (this.tenantId) {
      body.tenant_id = this.tenantId;
    }
    if (this.tenantSlug) {
      body.tenant_slug = this.tenantSlug;
    }
    if (this.orgId) {
      body.org_id = this.orgId;
    }
    if (this.orgSlug) {
      body.org_slug = this.orgSlug;
    }
    return body;
  }

  /**
   * Optional session-level hook invoked by rest/auth.ts after a successful
   * login()/verifyMfa() (CR-01, D-05). The base SharedSession (browser
   * persona) does not implement it — the browser reads document.cookie
   * directly on every request and has no jar to sync from. NodeSession
   * overrides this to populate `csrfToken` from its cookie jar and refresh
   * the cached access token.
   */
  onAuthenticated?(): Promise<void>;

  /** Moves whenever the session is replaced or ended (§9 rule 8). @internal */
  get credentialEpoch(): number {
    return this.#credentialEpoch;
  }

  /**
   * The request marks of an id read from the session at this moment (§27.4 rule 3). In a browser a
   * sign-in on the wire may already have replaced the cookies, so none is given out then.
   * @internal
   */
  pin(): { readonly axiamEpoch: number; readonly axiamPinned: true } {
    if (this.#changing > 0 && this.refusesRefreshWhileSigningIn) {
      throw new AuthError('the session is changing; the request was not sent');
    }
    return { axiamEpoch: this.#credentialEpoch, axiamPinned: true };
  }

  /**
   * The last step before a pinned request goes out: refuse it if its session is gone. A browser
   * attaches the cookies itself; `NodeSession` adds them here, in the same step.
   * @internal
   */
  attachPinned(config: AxiosRequestConfig & SessionRequestMarks): void {
    this.requireCurrent(config.axiamEpoch!);
  }

  /** Throws `AuthError` if the session changed, or closed, since `epoch`. @internal */
  requireCurrent(epoch: number): void {
    if (epoch !== this.#credentialEpoch || this.closed) {
      throw new AuthError('the session changed while the request was in flight');
    }
  }

  /**
   * The one refresh of this session, shared by `refresh()`, the REST 401 path and gRPC (§9).
   * Rejects with `AuthError`, without a call, while a login or logout is in progress.
   * @internal
   */
  refreshShared(headers?: Record<string, string>): Promise<void> {
    if (this.#changing > 0 && this.refusesRefreshWhileSigningIn) {
      return Promise.reject(new AuthError('the session is changing; the refresh was not sent'));
    }
    if (this.signedOut) {
      return Promise.reject(new AuthError('logged out; call login() first'));
    }
    return this.refreshGuard(() => this.doRefresh(headers));
  }

  /**
   * A browser's cookies are the platform's: a refresh sent beside a sign-in could overwrite it.
   * `NodeSession` keeps a late answer out of its jar and need not refuse.
   * @internal
   */
  protected get refusesRefreshWhileSigningIn(): boolean {
    return true;
  }

  /** The bound on a whole sign-in, refresh or logout, body included (§9 rule 10). @internal */
  deadlineConfig(): AxiosRequestConfig {
    const timeout = this.axios.defaults.timeout;
    return timeout && typeof AbortSignal.timeout === 'function'
      ? { signal: AbortSignal.timeout(timeout) }
      : {};
  }

  /** Whether the SDK, not a browser, decides which cookies a request carries. @internal */
  get ownsCookies(): boolean {
    return false;
  }

  /**
   * Keep the previous session's cookies off a sign-in request (§9 rule 10). A browser sends its
   * own, which the server ignores at sign-in; `NodeSession` overrides it.
   * @internal
   */
  withholdSession(config: AxiosRequestConfig): void {
    void config;
  }

  /** The config of a request that completes a sign-in; `needs` names a member its body has. @internal */
  signInConfig(signIn: SignIn, needs: string): AxiosRequestConfig {
    return { axiamSignIn: { ...signIn, needs }, ...this.deadlineConfig() } as AxiosRequestConfig;
  }

  /**
   * The one `POST /api/v1/auth/refresh` behind {@link refreshShared}. `NodeSession` overrides it.
   * @internal
   */
  doRefresh = async (headers?: Record<string, string>): Promise<void> => {
    const epoch = this.credentialEpoch;
    const wire = this.axios
      .post(REFRESH_PATH, this.buildRefreshBody(), { headers, ...this.deadlineConfig() })
      .then(() => [] as string[]);
    try {
      await this.trackRefresh(wire);
    } catch (err) {
      this.requireCurrent(epoch);
      throw err;
    }
    this.requireCurrent(epoch);
    this.noteRenewal();
    // §17.1 rule 9: a successful refresh clears the memo too.
    this.decisionMemo.clear();
    await this.onAuthenticated?.();
  };

  /** Offer `wire` to a logout for as long as it is unanswered. @internal */
  protected async trackRefresh(wire: Promise<string[]>): Promise<string[]> {
    this.inflightRefresh = wire;
    try {
      return await wire;
    } finally {
      if (this.inflightRefresh === wire) this.inflightRefresh = undefined;
    }
  }

  /**
   * Run a sign-in. Its requests carry {@link signInConfig}; a logout or `close()` meanwhile
   * refuses its answer. One of several requests calls {@link requireLive} before each further
   * one (§9 rule 9).
   * @internal
   */
  async changeCredentials<T>(run: (signIn: SignIn) => Promise<T>): Promise<T> {
    this.ensureOpen();
    const signIn: SignIn = { ended: this.#ended, started: (this.#started += 1) };
    const guard = this.refreshGuard as SessionRefreshGuard;
    this.#changing += 1;
    // A browser stores what a response sets whatever this object thinks of it, so there a
    // sign-in overtakes what is in flight from its start.
    if (this.refusesRefreshWhileSigningIn) this.#credentialEpoch += 1;
    try {
      await this.settleRefresh(guard.pending());
      this.requireLive(signIn);
      return await run(signIn);
    } finally {
      this.#changing -= 1;
    }
  }

  /**
   * Browser: wait for the refresh on the wire, so that whatever cookies it sets are set before
   * the new operation's. `NodeSession` keeps a late response out of its jar and does not wait.
   * @internal
   */
  protected async settleRefresh(onTheWire: Promise<void> | null): Promise<void> {
    await onTheWire?.catch(() => undefined);
  }

  /** Raise once the client is closed (§18.1 rule 4). @internal */
  ensureOpen(): void {
    if (this.closed) {
      throw new NetworkError('client is closed: this AxiamClient was shut down with close()');
    }
  }

  /** Raise if a logout, a close or the adoption of a later sign-in overtook this one. @internal */
  requireLive(signIn: SignIn): void {
    if (this.closed || signIn.ended !== this.#ended) {
      throw new AuthError('the session was ended while the sign-in was in flight');
    }
    if (signIn.started < this.#adopted) {
      throw new AuthError('a sign-in started after this one has already been adopted');
    }
  }

  /** How many refreshes have renewed the session's access token. @internal */
  get renewals(): number {
    return this.#renewals;
  }

  /** Count a renewal. @internal */
  protected noteRenewal(): void {
    this.#renewals += 1;
  }

  /**
   * Adopt a bearer credential (device login, client credentials). It is a login: the cookies,
   * CSRF token and identifiers of the session held before go in the same step (§9 rule 10).
   * @internal
   */
  adoptBearer(signIn: SignIn, token: Sensitive<string>, grant: 'device' | 'client' = 'device'): void {
    this.requireLive(signIn);
    this.#adopted = signIn.started;
    this.sessionChanged();
    this.#signIns += 1;
    this.forgetCredentials();
    this.principalScope = undefined;
    if (grant === 'device') this.deviceAccessToken = token;
    else this.clientAccessToken = token;
    this.authenticated = true;
  }

  /**
   * Make a sign-in's answer the session, in one step (§9 rule 10). Everything that can fail is
   * checked before anything changes, so an answer that yields no session leaves the previous one.
   * @internal
   */
  adopt(signIn: SignIn & { readonly needs: string }, response: AxiosResponse): void {
    this.requireLive(signIn);
    const data: unknown = response.data;
    if (typeof data !== 'object' || data === null || !(signIn.needs in data)) {
      throw new NetworkError('the sign-in response could not be read');
    }
    this.adoptCookies(response);
    this.#adopted = signIn.started;
    this.sessionChanged();
    this.#signIns += 1;
    this.deviceAccessToken = undefined;
    this.clientAccessToken = undefined;
    this.authenticated = true;
  }

  /** Note a change of credentials: nothing sent before it may write afterwards. @internal */
  sessionChanged(): void {
    this.#credentialEpoch += 1;
    (this.refreshGuard as SessionRefreshGuard).__reset();
    this.inflightRefresh = undefined;
    this.decisionMemo.clear();
  }

  /** The platform stores a browser's cookies; `NodeSession` puts them in its jar here. @internal */
  protected adoptCookies(response: AxiosResponse): void {
    this.csrfToken = undefined;
    this.adoptIdentity((response.data as { user?: SignedInUser }).user);
  }

  /** Store the cookies of an ordinary answer, if it is of the current session. @internal */
  storeResponseCookies(epoch: number, response: AxiosResponse): void {
    void epoch;
    void response;
  }

  /** Whether the access token is known to be gone without a request. A browser cannot tell. @internal */
  accessGone(): boolean {
    return false;
  }

  /** End the session here: forget it, and hand back what a logout needs. @internal */
  detach(actingHeaders: Record<string, string> | undefined): Detached {
    const inflight = this.inflightRefresh;
    this.#ended += 1;
    const signIns = this.#signIns;
    const detached = this.detachCredentials(inflight, actingHeaders, () => signIns !== this.#signIns);
    this.sessionChanged();
    this.authenticated = false;
    this.principalScope = undefined;
    this.forgetCredentials();
    this.signedOut = true;
    return detached;
  }

  /**
   * Browser: the platform holds the cookies, so the requests carry whatever it holds; once
   * another sign-in has replaced them, nothing more is sent.
   * @internal
   */
  protected detachCredentials(
    inflight: Promise<string[]> | undefined,
    actingHeaders: Record<string, string> | undefined,
    replaced: () => boolean,
  ): Detached {
    const body = this.buildRefreshBody();
    const requireSameCookies = (): void => {
      if (replaced()) {
        throw new AuthError('another sign-in replaced the session before the logout could finish');
      }
    };
    return {
      inflight,
      canSend: () => true,
      canRefresh: () => !replaced(),
      absorb: () => undefined,
      refresh: async () => {
        requireSameCookies();
        await this.axios.post(REFRESH_PATH, body, { headers: actingHeaders, ...this.deadlineConfig() });
        return [];
      },
      send: async () => {
        requireSameCookies();
        requireNoContent(await this.axios.post(LOGOUT_PATH, {}, { headers: actingHeaders, ...this.deadlineConfig() }));
      },
    };
  }

  /**
   * `logout` (§9 rule 9): the client forgets the session first; an access token that is expired or
   * refused is renewed once, privately, so that the session also ends at the server.
   * @internal
   */
  async endSession(actingHeaders: Record<string, string> | undefined): Promise<void> {
    // A device-certificate or client-credentials token names no session at the server: logout
    // discards it and sends nothing (§6.1 rule 11).
    const sessionless = this.bearerToken !== undefined;
    const detached = this.detach(actingHeaders);
    if (sessionless) return;
    let refreshed = false;
    let failure: unknown;
    if (detached.inflight) {
      // Its refresh token is spent: use what it returns rather than present the same one twice.
      refreshed = true;
      try {
        detached.absorb(await detached.inflight);
      } catch (err) {
        failure = err; // the logout is still sent, with the access token held
      }
    }
    if (detached.canSend() || (!refreshed && !detached.canRefresh())) {
      try {
        await detached.send();
        return;
      } catch (err) {
        if (refreshed) throw failure ?? err;
        if (!isUnauthorized(err) || !detached.canRefresh()) throw err;
      }
    } else if (refreshed) {
      throw failure ?? new AuthError('the session could not be logged out: no access token was left');
    }
    // A refusal is reported too: it does not prove that the session is over.
    detached.absorb(await detached.refresh());
    await detached.send();
  }

  /**
   * The tenant and organization `refresh` sends are the session's: taken from a sign-in's `user`
   * object where the response has one (the only source in a browser, where script cannot read the
   * `httpOnly` access token), else the configured UUIDs. `NodeSession` then fills in what the
   * access token names. Called with nothing, it forgets the previous session's.
   * @internal
   */
  adoptIdentity(user?: SignedInUser): void {
    this.resolvedTenantId = user?.tenant_id ?? this.tenantId;
    this.resolvedOrgId = user?.org_id ?? this.orgId;
    // §5.2.2 rule 1: absent means equal to the tenant.
    this.resolvedPrincipalTenantId = user?.principal_tenant_id ?? user?.tenant_id;
  }

  /** Drop every session credential this object holds. `NodeSession` also empties its jar. @internal */
  forgetCredentials(): void {
    this.adoptIdentity();
    this.csrfToken = undefined;
    this.deviceAccessToken = undefined;
    this.clientAccessToken = undefined;
  }

  /**
   * A rotation of a service account's secret ends that account's tokens (contract 1.76
   * §27.18 (b)): the adopted bearer credential is dropped, as a change of session, if its
   * unverified `sub` is `accountId`. A token of anyone else is kept.
   * @internal
   */
  dropBearerOf(accountId: string): void {
    const token = this.bearerToken;
    if (token === undefined || subjectOf(token.expose()) !== accountId.toLowerCase()) return;
    this.sessionChanged();
    this.forgetCredentials();
    this.principalScope = undefined;
    this.authenticated = false;
  }

  /** `close()`: discard a refresh in flight and drop the credentials. @internal */
  discardSession(): void {
    this.#ended += 1;
    this.sessionChanged();
    this.forgetCredentials();
  }

  /**
   * Host-isolation guard (3A, defense in depth): returns `true` when `url`
   * targets an origin (scheme, host and port) other than this session's base origin — an absolute
   * third-party URL, or a redirect that axios/the browser resolved off-origin.
   * The tenant identifier and CSRF token must never be attached to such a
   * request. A relative/host-less `url` (the normal case, merged against
   * `baseUrl`) is same-origin and returns `false`. Mirrors the Python SDK's
   * `_prepare_request` guard. Malformed input fails closed (treated as
   * foreign).
   */
  isForeignHost(url: string | undefined): boolean {
    if (!url) {
      return false;
    }
    try {
      // Origin, not host: a same-host URL on another scheme (`http://` against
      // an `https://` base) is a different origin and must not receive the
      // tenant header or the CSRF token in cleartext.
      const target = new URL(url, this.baseUrl);
      return target.origin !== new URL(this.baseUrl).origin;
    } catch {
      return true;
    }
  }

  /**
   * Axios config for a call that MUST NOT carry this session's own credential
   * — no jar cookie, no `Authorization` header — even when the session is
   * otherwise authenticated (CONTRACT.md §24.1, contract 1.45: the
   * `setup/register/*` pair takes a setup token as its only credential, and
   * an SDK MUST NOT attach a second one).
   *
   * The browser persona has no jar of its own to bypass: cookies ride solely
   * because of `withCredentials`, so turning it off for this one request is
   * the whole fix — the platform manages the rest, and this SDK never sets an
   * `Authorization` header on an `AxiamClient` call in the first place.
   * `NodeSession` overrides this: `withCredentials` has no effect on
   * axios's Node http adapter, whose cookie behaviour comes from the agent
   * attached to the instance, not from per-request config.
   */
  noCredentialsConfig(): AxiosRequestConfig {
    return { withCredentials: false };
  }

  /**
   * Axios config for a request to an `/oauth2/*` endpoint (CONTRACT.md §12.1
   * rule 3, §14.6; C163-12): {@link noCredentialsConfig} and, in the browser
   * persona, the fetch adapter with `credentials: 'omit'`.
   *
   * `withCredentials: false` on axios's default XHR adapter is not enough: that
   * adapter sends a same-origin cookie regardless, so an app served from the
   * AXIAM origin would still present `axiam_*` on a token or device request.
   * The fetch adapter derives its `credentials` from `withCredentials: false`
   * (`'omit'`); `fetchOptions.credentials` is set as well for adapters that
   * read it.
   *
   * `fetchOptions.redirect: 'error'` is the browser persona's half of CONTRACT.md §12.1
   * rule 3 ("No redirect is followed", C165-26). On the main client's `/oauth2/*` requests
   * it makes `fetch` reject, which every caller maps to a `NetworkError` that carries
   * neither the `Location` nor the request. Where `maxRedirects: 0` is set (the bare
   * transport, `bareRequest`), axios's fetch adapter substitutes `redirect: 'manual'`
   * (`lib/adapters/fetch.js`), so `'error'` is overridden there: the browser hands back an
   * opaque-redirect (status 0), and `bareRequest` maps status 0 or any `3xx` to a
   * `NetworkError` without the `Location` (`bareTransport.ts`).
   * `NodeSession` overrides this to {@link noCredentialsConfig}: its jar-free
   * agent pair is what keeps the cookies off there, and the fetch adapter
   * would bypass that pair.
   */
  oauth2RequestConfig(): AxiosRequestConfig {
    return { ...this.noCredentialsConfig(), adapter: 'fetch', fetchOptions: { credentials: 'omit', redirect: 'error' } };
  }
}

/**
 * Resolve the required tenant header value from options (§5). Throws if
 * neither tenantSlug nor tenantId is provided — there is no default tenant.
 */
export function resolveTenantHeaderValue(options: AxiamClientOptions): string {
  if (options.tenantSlug) {
    return options.tenantSlug;
  }
  if (options.tenantId) {
    return options.tenantId;
  }
  throw new Error(
    'AxiamClient construction requires a tenant: provide either tenantSlug or tenantId (CONTRACT.md §5).',
  );
}

/**
 * The options an `https.Agent` (or `HttpsCookieAgent`) is constructed with for `tls`.
 *
 * Node's `ca` option REPLACES the process trust store (bundled roots, OpenSSL's under
 * `--use-openssl-ca`, `NODE_EXTRA_CA_CERTS`), but CONTRACT.md §6 makes `customCa` an ADDED anchor. So
 * when a CA is configured the agent gets a secure context that starts from that store, has the CA
 * added to it, and carries the client identity (§6.1). Server verification stays at its default;
 * there is no way to switch it off through this function (#176).
 */
export function agentTlsOptions(tls: NodeTlsOptions | undefined): Record<string, unknown> {
  // §6.3: TLS 1.3 minimum; §6.2: X25519MLKEM768 first where the runtime's OpenSSL has it. This agent alone.
  const groups = sdkTlsOptions(tls?.preferStrongestKex);
  if (tls === undefined) return { ...groups };
  if (tls.ca === undefined) {
    return {
      ...(tls.cert !== undefined ? { cert: tls.cert } : {}),
      ...(tls.key !== undefined ? { key: tls.key } : {}),
      ...groups,
    };
  }
  const tlsMod = loadNodeBuiltin<typeof import('node:tls')>('node:tls');
  // With a `secureContext`, `tls.connect` ignores a separate `minVersion`/`ecdhCurve`: both go into the context.
  const secureContext = tlsMod.createSecureContext({
    ...(tls.cert !== undefined ? { cert: tls.cert } : {}),
    ...(tls.key !== undefined ? { key: tls.key } : {}),
    ...groups,
  });
  // `addCACert` is not in the public typings; it is what `ca` itself calls after clearing the store.
  (secureContext as unknown as { context: { addCACert(pem: string): void } }).context.addCACert(tls.ca);
  return { secureContext };
}

/**
 * Build the Node-only `https.Agent` carrying the customCa server-trust PEM
 * (§6) and/or the mTLS client identity (§6.1). Guarded by
 * `typeof process !== 'undefined'` as a CAPABILITY guard (Node has node:https
 * available), NOT a persona-sniffing branch — browsers ignore both customCa
 * and the client certificate entirely since the platform manages TLS itself.
 *
 * The client cert/key (§6.1) is an ADDITIVE client credential: it is passed
 * as `{ cert, key }` alongside `{ ca }` and NEVER touches `rejectUnauthorized`
 * — strict server verification stays at its secure default. The private key is
 * exposed from its {@link ClientIdentity} `Sensitive` wrapper only here, at the
 * point of handing it to the TLS stack, and is not retained anywhere else.
 */
/**
 * Load a Node builtin without ever statically referencing it — this file is
 * shared with the browser-safe `.`/`/rest` entries, so it must not import
 * `node:https`/`node:http` at the top level, yet the Node persona needs one
 * synchronously (session construction, and {@link SharedSession.noCredentialsConfig}).
 *
 * `process.getBuiltinModule` (Node >= 20.16 / >= 22.3) loads a builtin with no
 * module system involved — no `import`, no `require`, nothing for a bundler to
 * rewrite. A bare `require('node:...')` satisfies the "no static import"
 * constraint but not the synchronous-under-ESM one: tsup rewrites it into a
 * shim that throws `Dynamic require of "..." is not supported`, so under
 * genuine Node ESM (`axiam-sdk/node`'s `import` condition) it would fail
 * before the module ever loaded. Reached off `process`, which every caller has
 * already capability-guarded, so a browser bundle never evaluates this.
 */
function loadNodeBuiltin<T>(id: 'node:https' | 'node:http' | 'node:tls'): T {
  const getBuiltinModule = (
    process as unknown as { getBuiltinModule?: (moduleId: string) => unknown }
  ).getBuiltinModule;
  if (typeof getBuiltinModule === 'function') {
    return getBuiltinModule.call(process, id) as T;
  }
  // Older Node (the package still declares engines.node >= 18). `require` is
  // real in the CJS build, so this keeps working there; in the ESM build it is
  // the throwing shim, and the catch turns that into an error that says what
  // to actually do instead of leaking a bundler implementation detail.
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require(id) as T;
  } catch {
    throw new Error(
      `this call requires Node's ${id} module, which this ESM build cannot load on Node ${process.version}: ` +
        'process.getBuiltinModule is unavailable (added in Node 20.16 / 22.3) and `require` does not exist in an ES module. ' +
        'Upgrade Node to >= 20.16, or load the CommonJS build (CONTRACT.md §6 / §6.1).',
    );
  }
}

/**
 * Build the Node-only `https.Agent` carrying the customCa server-trust PEM
 * (§6) and/or the mTLS client identity (§6.1). Guarded by
 * `typeof process !== 'undefined'` as a CAPABILITY guard (Node has node:https
 * available), NOT a persona-sniffing branch — browsers ignore both customCa
 * and the client certificate entirely since the platform manages TLS itself.
 *
 * The client cert/key (§6.1) is an ADDITIVE client credential: it is passed
 * as `{ cert, key }` alongside `{ ca }` and NEVER touches `rejectUnauthorized`
 * — strict server verification stays at its secure default. The private key is
 * exposed from its {@link ClientIdentity} `Sensitive` wrapper only here, at the
 * point of handing it to the TLS stack, and is not retained anywhere else.
 */
function loadNodeHttps(): typeof import('node:https') {
  return loadNodeBuiltin<typeof import('node:https')>('node:https');
}

/**
 * The TLS material each session was configured with, kept OUT of the session's
 * own (public) fields because it holds the client private key (§6.1 rule 3 /
 * §7). Read only through {@link nodeTlsOptionsOf}, by the Node JWKS verifiers.
 */
const sessionTlsOptions = new WeakMap<SharedSession, NodeTlsOptions>();

function registerTlsOptions(session: SharedSession, options: AxiamClientOptions): void {
  if (options.customCa === undefined && options.clientCert === undefined && !options.preferStrongestKex) return;
  try {
    const tls = resolveNodeTlsOptions(options);
    if (tls !== undefined) sessionTlsOptions.set(session, tls);
  } catch {
    // Invalid material is rejected by `createSession` / `createNodeSession`,
    // which validate before constructing; a hand-built session simply has none.
  }
}

/**
 * The TLS material `session` was configured with (`customCa`, §6.1 identity),
 * for the JWKS fetch that must trust the same CA as its REST calls (#175).
 * `undefined` when the session has none.
 *
 * The client identity (`cert`/`key`) is included ONLY when `targetUrl` has the
 * same origin as the session's base URL (or none is given): a `jwks_uri` on
 * another host (§12.3 rule 6) gets `customCa` trust alone, so the identity is
 * never presented to a server the client was not configured to authenticate to.
 *
 * Not exported from the package barrel: the result holds the private key.
 */
export function nodeTlsOptionsOf(session: SharedSession, targetUrl?: string): NodeTlsOptions | undefined {
  const tls = sessionTlsOptions.get(session);
  if (tls === undefined || targetUrl === undefined) return tls;
  let sameOrigin = false;
  try {
    sameOrigin = new URL(targetUrl).origin === new URL(session.baseUrl).origin;
  } catch {
    sameOrigin = false;
  }
  if (sameOrigin) return tls;
  const { ca, preferStrongestKex } = tls;
  return ca !== undefined || preferStrongestKex ? { ca, preferStrongestKex } : undefined;
}

export interface NodeTlsOptions {
  /** §6 server-trust PEM bundle. */
  ca?: string;
  /** §6.1 client-certificate chain (PEM). */
  cert?: string;
  /** §6.1 private key (PEM). Secret material — never logged or retained. */
  key?: string;
  /** §6.2 rule 8. */
  preferStrongestKex?: boolean;
}

/**
 * The TLS material for a Node agent, or `undefined` when there is nothing to
 * configure. `rejectUnauthorized` is deliberately absent: strict server
 * verification stays at its secure default and this object never carries a
 * TLS-bypass switch (§6).
 *
 * Split out from {@link maybeBuildHttpsAgent} because the Node persona cannot
 * use a plain `https.Agent` at all — see {@link resolveNodeTlsOptions}.
 */
function tlsOptionsFrom(
  customCa: string | undefined,
  identity: ClientIdentity | undefined,
  preferStrongestKex?: boolean,
): NodeTlsOptions | undefined {
  if (!customCa) {
    // Still short-circuit only when there is nothing to configure at all.
    if (!identity && !preferStrongestKex) {
      return undefined;
    }
  } else if (!customCa.includes(PEM_MARKER)) {
    throw new Error(
      'customCa must be a PEM-encoded certificate (expected to contain "-----BEGIN CERTIFICATE-----") (CONTRACT.md §6).',
    );
  }
  return {
    ...(customCa ? { ca: customCa } : {}),
    ...(identity ? { cert: identity.cert, key: identity.key.expose() } : {}),
    ...(preferStrongestKex ? { preferStrongestKex } : {}),
  };
}

/**
 * Re-derive the Node TLS options from client options, for a persona that must
 * build its own agent rather than use the one {@link createSession} attaches.
 *
 * The Node persona is exactly that case. `axios-cookiejar-support`'s request
 * interceptor THROWS ("does not support for use with other http(s).Agent")
 * when it finds an `httpsAgent` it did not create, and otherwise overwrites
 * the agent with a bare `HttpsCookieAgent` — so under `createNodeClient` a
 * customCa or client certificate was either fatal or silently discarded,
 * independently of the ESM/require problem in {@link loadNodeHttps}. The Node
 * persona therefore constructs ONE agent that is both jar-aware and
 * TLS-configured (see `src/node/cookieJar.ts`), using these options.
 *
 * Not exported from the package barrel: the returned object holds the private
 * key (§6.1 rule 3 / §7), and its only legitimate consumer is the agent
 * construction inside this SDK.
 */
export function resolveNodeTlsOptions(options: AxiamClientOptions): NodeTlsOptions | undefined {
  return tlsOptionsFrom(options.customCa, resolveClientIdentity(options), options.preferStrongestKex);
}

/**
 * A pair of plain (non-jar) Node agents, TLS-configured from the same
 * material {@link resolveNodeTlsOptions} produces, for `NodeSession`'s
 * {@link SharedSession.noCredentialsConfig}. Deliberately **not** the
 * jar-wrapped `HttpCookieAgent`/`HttpsCookieAgent` `wrapAxios` builds
 * (`src/node/cookieJar.ts`): that agent injects this session's cookies into
 * every request it carries regardless of axios per-request config (it acts at
 * the raw `http.ClientRequest` layer — see `create_cookie_agent.js`'s
 * `addRequest` override), so a call that must not carry them needs a
 * different agent object entirely, not a config flag.
 *
 * Built once, lazily, and cached by the caller — `https.Agent`/`http.Agent`
 * pool connections, and there is no reason for the one call a client makes
 * with no session to open a fresh socket every time.
 */
export function buildPlainNodeAgents(tls: NodeTlsOptions | undefined): {
  httpAgent: unknown;
  httpsAgent: unknown;
} {
  const http = loadNodeBuiltin<typeof import('node:http')>('node:http');
  const https = loadNodeHttps();
  return {
    httpAgent: new http.Agent(),
    httpsAgent: buildSdkHttpsAgent(https, tls),
  };
}

/**
 * An `https.Agent` this SDK owns, carrying `tls` (§6/§6.1) and, where the
 * runtime has it, the §6.2 hybrid-first group list; registered so the client
 * can report what it offers and what it negotiated.
 */
function buildSdkHttpsAgent(https: typeof import('node:https'), tls: NodeTlsOptions | undefined): unknown {
  return registerSdkAgent(new https.Agent(agentTlsOptions(tls)), pqEcdhCurve() !== undefined);
}

function maybeBuildHttpsAgent(
  customCa: string | undefined,
  identity: ClientIdentity | undefined,
  preferStrongestKex: boolean | undefined,
): unknown {
  const tls = tlsOptionsFrom(customCa, identity, preferStrongestKex);
  // §6.3/§6.2: under Node an agent is built even with no TLS material, so this
  // client's connections get the TLS 1.3 floor and the hybrid-first group list
  // without touching the process-wide `https.globalAgent` (§6.2 rule 3).
  if (!nodeTlsAvailable()) {
    // Browser: the platform owns TLS (§6.3 rule 4); customCa and the client
    // cert have no effect there (a browser cannot present a client certificate from JS).
    return undefined;
  }
  // Node capability guard — resolved lazily (see loadNodeHttps) so this
  // branch never executes, and never needs to resolve, in a browser bundle.
  const https = loadNodeHttps();
  return buildSdkHttpsAgent(https, tls);
}

/** Build the axios instance + SharedSession for an AxiamClient (D-13/D-25). */
export function createSession(options: AxiamClientOptions): SharedSession {
  const tenantHeaderValue = resolveTenantHeaderValue(options);
  assertSecureUrl('baseUrl', options.baseUrl);

  // customCa is validated (PEM-shape) even when running in an environment
  // that will end up ignoring it (browser), so construction fails fast and
  // consistently across personas (§6).
  if (options.customCa !== undefined && !options.customCa.includes(PEM_MARKER)) {
    throw new Error(
      'customCa must be a PEM-encoded certificate (expected to contain "-----BEGIN CERTIFICATE-----") (CONTRACT.md §6).',
    );
  }

  // The mTLS client identity (§6.1) is likewise validated on every persona so
  // a one-of/bad-PEM misconfiguration throws identically in browser and Node,
  // even though only Node presents the certificate.
  const clientIdentity = resolveClientIdentity(options);

  const httpsAgent = maybeBuildHttpsAgent(options.customCa, clientIdentity, options.preferStrongestKex);

  const axiosInstance = axios.create({
    baseURL: options.baseUrl,
    withCredentials: true,
    timeout: options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
    ...(httpsAgent ? { httpsAgent } : {}),
  });

  const session = new SharedSession(options, axiosInstance, tenantHeaderValue);

  // Attach X-Tenant-ID to every outgoing request (§5.2) — except when the
  // request targets a host other than our own origin (host-isolation, 3A).
  axiosInstance.interceptors.request.use((config) => {
    if (session.isForeignHost(config.url)) {
      return config;
    }
    config.headers = config.headers ?? {};
    config.headers['X-Tenant-ID'] = session.tenantHeaderValue;
    return config;
  });

  // §6.2 rule 5: note the key-exchange group of each finished request's TLS
  // socket, for `AxiamClient.negotiatedKeyExchangeGroup()`. Reads only; the
  // response or error passes through unchanged.
  axiosInstance.interceptors.response.use(
    (response) => {
      recordNegotiatedGroup(axiosInstance, response.config?.httpsAgent, response.request, true);
      return response;
    },
    (error: unknown) => {
      const e = error as { config?: { httpsAgent?: unknown }; request?: unknown; response?: unknown } | null;
      recordNegotiatedGroup(axiosInstance, e?.config?.httpsAgent, e?.request, e?.response !== undefined);
      return Promise.reject(error);
    },
  );

  // The §6.1 device-token interceptor (contract 1.51) is installed by
  // `installInterceptors` (rest/interceptors.ts) instead of here, alongside
  // CSRF/refresh — NOT here, deliberately. This function's `session` is
  // discarded by the Node persona once its `.axios`/`.tenantHeaderValue` are
  // lifted into a wrapping `NodeSession` (see `createNodeSession`); an
  // interceptor closing over it would keep reading a `deviceAccessToken`
  // that `authenticateDevice()` actually sets on the *NodeSession*, and
  // never see it. `installInterceptors` runs against whichever session
  // `AxiamClient`'s constructor was actually given, which is always the
  // right one.
  return session;
}
