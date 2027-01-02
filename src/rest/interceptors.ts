// Axios interceptors: CSRF forwarding (D-05, §3) + reactive single-flight
// 401->refresh (D-07, §9). Mirrors frontend/src/lib/api.ts's proven pattern,
// generalized off the app store: this is a library, not an app — refresh
// failure clears session auth state and rejects; it never redirects
// (no window.location access anywhere in this module).

import { refuseForeignRedirect } from '../core/redirectPolicy.js';
import type { AxiosError, AxiosInstance, AxiosRequestConfig, InternalAxiosRequestConfig } from 'axios';
import { AuthError, csrfHeaderForMethod, mapHttpStatusToError } from '../core/index.js';
import { trimTrailingSlashes } from '../core/url.js';
import type { SessionRequestMarks, SharedSession } from './session.js';

/**
 * Endpoints that must never trigger a silent refresh (§9.3, §12.3 rule 3).
 *
 * Two groups:
 * - the refresh endpoint itself plus login/logout — not
 *   authenticated-session-continuation calls, so refreshing would only build
 *   an infinite loop;
 * - the `/oauth2/*` endpoints — they authenticate the *client* with
 *   `client_id`/`client_secret`, not the user session. A `401` there is a
 *   client-credential failure, not a session expiry, so retrying after a
 *   session refresh cannot help and MUST NOT enter the §9 guard
 *   (CONTRACT.md §12.3 rule 3). `oidcRefresh` reaches the §9 guard through
 *   its own explicit call path instead (`OidcClient.oidcRefresh`).
 */
export const SKIP_REFRESH = [
  '/api/v1/auth/refresh',
  '/api/v1/auth/login',
  '/api/v1/auth/logout',
  // CONTRACT.md §6.1 rule 11 / CONTRACT 1.52 N4.5 (C-12): "A `401` on the
  // device POST itself ... is `AuthError`, with no refresh call ... even
  // when the client holds an earlier session." Without this entry, a client
  // that already completed a password login (`session.authenticated ===
  // true`) and then called `authenticateDevice()` into a refusal had that
  // 401 misread as an ordinary authenticated-session 401 — this IS the
  // login, so it must never itself trigger a refresh-then-retry cycle,
  // regardless of what session state came before it.
  '/api/v1/auth/device',
  '/oauth2/token',
  // CONTRACT.md §14.2 rule 5 (contract 1.62): a client that fails to
  // authenticate at the device endpoints is `401 invalid_client`, which is not
  // an expired session and which refreshing cannot fix. `/oauth2/token` (the
  // poll) was already here; the authorization endpoint now authenticates the
  // client too, so its 401 must not enter the §9 guard either.
  '/oauth2/device_authorization',
  '/oauth2/introspect',
  '/oauth2/revoke',
];

/**
 * Per-request opt-out of the §9 refresh-and-replay (contract 1.74, §5.2 rule 4
 * and §38.1 rule 12).
 *
 * Set on a request whose body carries the caller's `current_password`: its
 * `401` is a wrong password as often as an expired session, every wrong
 * attempt counts against the tenant's lockout policy, and replaying it after a
 * refresh would spend a second attempt on the password the server has just
 * refused. Such a `401` is mapped to `AuthError` at once and the session is
 * left as it was; the caller refreshes and calls again if it was the session.
 *
 * A config key rather than a URL in {@link SKIP_REFRESH}: `users.update`
 * carries a password on some calls and not on others, and only the request
 * knows which.
 */
export const NO_REFRESH_REPLAY = 'axiamNoRefreshReplay';

/** The body members that are the current password or a single-use proof. */
const SENT_ONCE_MEMBERS = ['current_password', 'step_up_token', 'factor_proof', 'totp_code', 'state_token', 'setup_token', 'state', 'token'];

/**
 * Whether a request body carries the current password or a single-use proof (contract 1.74,
 * §38.1 rule 12): such a request is sent once, and its `401` starts no refresh. `data` is the
 * object before serialization or the JSON string after it.
 */
export function isSentOnce(data: unknown): boolean {
  let body = data;
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body) as unknown;
    } catch {
      return false; // a form body: the /oauth2 endpoints are never refreshed
    }
  }
  return typeof body === 'object' && body !== null && SENT_ONCE_MEMBERS.some((member) => member in body);
}

/** A request config carrying {@link NO_REFRESH_REPLAY}, to spread into a call's own config. */
export function noRefreshReplay(): AxiosRequestConfig {
  return { [NO_REFRESH_REPLAY]: true } as AxiosRequestConfig;
}

type RetryableRequestConfig = InternalAxiosRequestConfig & {
  _retry?: boolean;
  /** The session this request was first sent under (§9 rule 8). */
  axiamEpoch?: number;
  /** How many times the session had been renewed when this request was sent. */
  axiamRenewals?: number;
  [NO_REFRESH_REPLAY]?: boolean;
} & SessionRequestMarks;

/**
 * Request interceptor: forwards the axiam_csrf cookie as X-CSRF-Token on
 * state-changing methods (POST/PUT/PATCH/DELETE) per §3/D-05.
 *
 * Browser: reads `document.cookie` directly (guarded by `typeof document !==
 * 'undefined'`). Node: reads the session's csrfToken store, populated by the
 * Node persona's cookie-jar read (17-03) — left undefined here since no jar
 * exists in the browser-only REST core built by this plan.
 */
export function installCsrfInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  axiosInstance.interceptors.request.use((config: InternalAxiosRequestConfig) => {
    // Host-isolation (3A): never echo the CSRF token to an off-origin host.
    const marks = config as RetryableRequestConfig;
    if (session.isForeignHost(config.url) || marks.axiamDetached) {
      return config;
    }
    // CONTRACT.md §6.1 rule 11, §12.1 rule 3, §14.6 (contract 1.63): no
    // `X-CSRF-Token` on an `/oauth2/*` request — it authenticates the client
    // through the form body (or the TLS certificate), never the session.
    if (isOAuth2Endpoint(config.url, session.baseUrl)) {
      return config;
    }
    const method = (config.method ?? 'get').toLowerCase();
    const cookieString = typeof document !== 'undefined' ? document.cookie : '';
    const csrfToken =
      typeof document !== 'undefined' ? csrfHeaderForMethod(method, cookieString) : csrfHeaderForMethod(method, session.csrfToken ? `axiam_csrf=${session.csrfToken}` : '');

    // §9 rule 10: a sign-in carries nothing of the previous session.
    if (csrfToken && !((marks.axiamSignIn || marks.axiamSignInStart) && session.ownsCookies)) {
      config.headers = config.headers ?? {};
      config.headers['X-CSRF-Token'] = csrfToken;
    }
    return config;
  });
}

/**
 * Response interceptor: on 401 (when authenticated, not a SKIP_REFRESH url,
 * not already retried) performs a reactive single-flight refresh and replays
 * the original request (D-07/§9). Non-2xx responses are mapped through
 * core's mapHttpStatusToError.
 */
export function installRefreshInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  axiosInstance.interceptors.response.use(
    (response) => response,
    async (error: AxiosError) => {
      const originalRequest = error.config as RetryableRequestConfig | undefined;

      if (!originalRequest || !error.response) {
        // No response at all (network/timeout) — surface as NetworkError below via caller mapping.
        return Promise.reject(error);
      }

      const status = error.response.status;
      const url = originalRequest.url ?? '';
      const isSkipRefresh =
        SKIP_REFRESH.some((skipUrl) => url.includes(skipUrl)) ||
        originalRequest[NO_REFRESH_REPLAY] === true ||
        isSentOnce(originalRequest.data);
      // §6.1 rule 6 (contract 1.51): a device token has no refresh token
      // behind it. A later 401 on it is AuthError, never a refresh attempt —
      // there is nothing the §9 guard could spend, and the recovery path is
      // calling authenticateDevice() again (one TLS handshake), not this.
      const isDeviceSession = session.bearerToken !== undefined;

      const epoch = originalRequest.axiamEpoch ?? session.credentialEpoch;
      // §9 rule 8: a request of an earlier session is never replayed under the next one.
      if (status === 401 && !isSkipRefresh && epoch !== session.credentialEpoch) {
        return Promise.reject(mapHttpStatusToError(401, 'the session changed while the request was in flight', { cause: error }));
      }

      if (status === 401 && !originalRequest._retry && !isSkipRefresh && session.authenticated && !isDeviceSession) {
        // CQ-F32: set _retry BEFORE the refresh call so a 401 on the replayed
        // request cannot trigger a second refresh cycle.
        originalRequest._retry = true;

        try {
          // Renewed since this request went out: replay with the new token, no second refresh.
          if ((originalRequest.axiamRenewals ?? session.renewals) === session.renewals) {
            await session.refreshShared();
          }
          session.requireCurrent(epoch);
          return axiosInstance(originalRequest);
        } catch (refreshError) {
          // Only the session that failed to refresh is signed out; a newer one is left alone.
          if (epoch === session.credentialEpoch) {
            session.authenticated = false;
            session.csrfToken = undefined;
          }
          return Promise.reject(
            mapHttpStatusToError(401, 'session refresh failed; re-authentication required', {
              cause: refreshError,
            }),
          );
        }
      }

      if (status === 401 && (isSkipRefresh || isDeviceSession)) {
        // url + body are forwarded so the mapper can apply the
        // endpoint-qualified §2 row: a 401 from /oauth2/introspect or
        // /oauth2/revoke carrying an OAuth2ErrorResponse body becomes an
        // OAuthProtocolError rather than a bare AuthError (§12.3 rule 3).
        return Promise.reject(
          mapHttpStatusToError(401, 'authentication failed', {
            url,
            body: error.response.data,
            cause: error,
          }),
        );
      }

      return Promise.reject(error);
    },
  );
}

/**
 * True for a request to an `/oauth2/*` endpoint: the request path, relative to the base
 * URL's own path, begins with `/oauth2/` (absolute or relative `url`; query ignored). A prefix
 * match, not a substring one — `/api/v1/auth/federation/oauth2/callback` is an ordinary
 * session endpoint whose `Set-Cookie` the jar must keep.
 */
export function isOAuth2Endpoint(url: string | undefined, baseUrl: string): boolean {
  if (!url) {
    return false;
  }
  try {
    const base = new URL(baseUrl);
    let path = new URL(url, base).pathname;
    const prefix = trimTrailingSlashes(base.pathname);
    if (prefix !== '' && path.startsWith(`${prefix}/`)) {
      path = path.slice(prefix.length);
    }
    return path.startsWith('/oauth2/');
  } catch {
    return false;
  }
}

const BEARER_INSTALLED = new WeakSet<AxiosInstance>();

/**
 * Request interceptor: once `authenticateDevice()` has adopted a token
 * (`session.deviceAccessToken`), every same-origin request carries it as
 * `Authorization: Bearer` — except to `/oauth2/*`, which gets no `Authorization`
 * header at all (§6.1 rule 11, §14.6, C162-05) — and rides the jar-free agent pair
 * `noCredentialsConfig()` builds — TLS-configured (the client certificate
 * stays on the connection), but with no cookie jar attached (CONTRACT.md
 * §6.1 rules 6-10, contract 1.51).
 *
 * The server reads the `axiam_access` cookie BEFORE the `Authorization`
 * header, so leaving the jar attached would let a cookie from an earlier
 * session on this same client silently outrank this token and the request
 * would run as that earlier session's principal — the exact hazard the
 * reference Rust SDK's own re-vendor flagged ("what the plan did not
 * anticipate", note 3). A session that never calls `authenticateDevice()`
 * is byte-for-byte unaffected: `deviceAccessToken` stays `undefined` and
 * this branch never runs.
 *
 * Installed by `installInterceptors` (bound to whichever `session`
 * `AxiamClient`'s constructor was actually given — the Node persona's real
 * `NodeSession`, not the transient `SharedSession` `createSession()`
 * discards after lifting its `.axios`/`.tenantHeaderValue` into it) rather
 * than inside `session.ts`'s `createSession`, so it always observes the
 * `deviceAccessToken` `authenticateDevice()` actually sets.
 */
export function installDeviceTokenInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  if (BEARER_INSTALLED.has(axiosInstance)) return;
  BEARER_INSTALLED.add(axiosInstance);
  axiosInstance.interceptors.request.use((config) => {
    // A sign-in and a logout choose their own credentials.
    const marks = config as RetryableRequestConfig;
    if (marks.axiamSignIn || marks.axiamSignInStart || marks.axiamDetached) {
      if (marks.axiamSignIn || marks.axiamSignInStart) session.withholdSession(config);
      return config;
    }
    const deviceToken = session.deviceAccessToken ?? session.clientAccessToken;
    const oauth2 = isOAuth2Endpoint(config.url, session.baseUrl);
    if (session.isForeignHost(config.url) || (deviceToken === undefined && !oauth2)) {
      return config;
    }
    // An `/oauth2/*` request also gets the browser persona's fetch adapter with
    // `credentials: 'omit'` (C163-12); the other credential-free calls do not.
    const noCred = oauth2 ? session.oauth2RequestConfig() : session.noCredentialsConfig();
    Object.assign(config, noCred);
    config.headers = config.headers ?? {};
    if (oauth2) {
      // CONTRACT.md §6.1 rule 11, §12.1 rule 3 and §14.6 (contract 1.62, C162-05;
      // contract 1.63 extends it to the session cookies and `X-CSRF-Token`):
      // an `/oauth2/*` endpoint authenticates the client through the form body
      // (or the TLS certificate), so neither the adopted device credential nor
      // an `axiam_*` session cookie rides on it — the cookie stays out through
      // the jar-free agent pair above, and the CSRF interceptor adds no
      // `X-CSRF-Token` there. A credential the caller passes explicitly to
      // one call (RFC 7591/7592 registration tokens) travels on the bare
      // transport, which never reaches this interceptor.
      // An `Authorization` the caller set on this one call is left as given.
      return config;
    }
    config.headers['Authorization'] = `Bearer ${deviceToken!.expose()}`;
    // Belt and braces alongside the agent swap above: an explicit empty
    // Cookie header is what the reference Rust SDK relies on to make sure a
    // stale session cookie cannot ride beside this token even if something
    // downstream of noCredentialsConfig() still had one to offer.
    config.headers['Cookie'] = '';
    return config;
  });
}

/** The `/api/v1/auth/*` operations that act for the signed-in account. */
const SIGNED_IN_AUTH = /\/api\/v1\/auth\/(mfa\/enroll|mfa\/confirm|webauthn\/register\/)/;

/** The instances that already have the commit interceptor: a `NodeSession` installs its own. */
const committing = new WeakSet<AxiosInstance>();

/**
 * Takes what a response sets into the session (§9 rule 10): a sign-in whole, an ordinary answer
 * only if it was sent under the current session. Installed first, so that the handlers after it
 * see the session as the response left it.
 */
export function installResponseCommitInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  if (committing.has(axiosInstance)) return;
  committing.add(axiosInstance);
  axiosInstance.interceptors.request.use((config) => {
    (config as RetryableRequestConfig).axiamEpoch ??= session.credentialEpoch;
    return config;
  });
  const ordinary = (config: RetryableRequestConfig): boolean =>
    !config.axiamDetached &&
    !config.axiamSignIn &&
    // A refresh commits its own cookies, after its own session check.
    !config.url?.endsWith('/api/v1/auth/refresh') &&
    !session.isForeignHost(config.url) &&
    !isOAuth2Endpoint(config.url, session.baseUrl);
  axiosInstance.interceptors.response.use(
    (response) => {
      const config = response.config as RetryableRequestConfig;
      if (config.axiamSignIn && !config.axiamDetached && response.status === 200) {
        session.adopt(config.axiamSignIn, response);
      } else if (ordinary(config)) {
        session.storeResponseCookies(config.axiamEpoch ?? session.credentialEpoch, response);
      }
      return response;
    },
    (error: AxiosError) => {
      const config = error.config as RetryableRequestConfig | undefined;
      if (config && error.response && ordinary(config)) {
        session.storeResponseCookies(config.axiamEpoch ?? session.credentialEpoch, error.response);
      }
      return Promise.reject(error);
    },
  );
}

/**
 * Records the session each request is sent under, and after a logout refuses an authenticated
 * call without sending it (§9 rule 8).
 */
export function installSessionEpochInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  axiosInstance.interceptors.request.use((config) => {
    const request = config as RetryableRequestConfig;
    if (request.axiamDetached) {
      return config;
    }
    request.axiamEpoch ??= session.credentialEpoch;
    // Compared again as the last step before a replay goes out (§9 rule 8).
    if (request.axiamEpoch !== session.credentialEpoch) {
      throw new AuthError('the session changed while the request was in flight');
    }
    request.axiamRenewals = session.renewals;
    const url = config.url ?? '';
    const needsSession = url.includes('/api/v1/') && (!url.includes('/api/v1/auth/') || SIGNED_IN_AUTH.test(url));
    if (session.signedOut && needsSession) {
      throw new AuthError('logged out; call login() first');
    }
    return config;
  });
}

/**
 * A `GET` or `HEAD` follows a redirect only where {@link refuseForeignRedirect} allows it; any other request
 * follows none, whatever the host: a `307` or `308` would send the body, a password included,
 * again. (Node; a browser follows by itself.)
 *
 * A request that is sent once ({@link isSentOnce}, {@link NO_REFRESH_REPLAY}) and whose access
 * token is known to be gone is preceded by the refresh, since it cannot be replayed after one. The
 * link-offer routes under `/api/v1/auth/` need no session, so they do not wait for one.
 */
function installWriteInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  axiosInstance.interceptors.request.use(async (config) => {
    const method = (config.method ?? 'get').toLowerCase();
    if (method !== 'get' && method !== 'head') config.maxRedirects = 0;
    else config.beforeRedirect = refuseForeignRedirect;
    const marked = (config as RetryableRequestConfig)[NO_REFRESH_REPLAY] === true && !config.url?.includes('/api/v1/auth/');
    const sentOnce = marked || isSentOnce(config.data);
    if (session.authenticated && session.bearerToken === undefined && sentOnce && session.accessGone()) {
      // A failed refresh is left to the request's own answer.
      await session.refreshShared().catch(() => undefined);
    }
    return config;
  });
}

/** Sends a request that carries an id of its session only under that session (§27.4 rule 3). */
function installPinInterceptor(axiosInstance: AxiosInstance, session: SharedSession): void {
  axiosInstance.interceptors.request.use((config) => {
    if ((config as RetryableRequestConfig).axiamPinned) session.attachPinned(config);
    return config;
  });
}

/** Install the CSRF, reactive single-flight refresh, and §6.1 device-token interceptors. */
export function installInterceptors(axiosInstance: AxiosInstance, session: SharedSession): void {
  // Registered first, so run last: request interceptors run in reverse order.
  installPinInterceptor(axiosInstance, session);
  installWriteInterceptor(axiosInstance, session);
  installCsrfInterceptor(axiosInstance, session);
  installResponseCommitInterceptor(axiosInstance, session);
  installRefreshInterceptor(axiosInstance, session);
  installDeviceTokenInterceptor(axiosInstance, session);
  installSessionEpochInterceptor(axiosInstance, session);
}
