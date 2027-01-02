// OIDC / SSO relying-party helpers — CONTRACT.md §12 (contract 1.38).
//
// The thirteen canonical §12 operations, under the exact §12.2 TypeScript
// names: oidcDiscover, oidcBegin, oidcExchange, oidcRefresh,
// loginClientCredentials, introspect, revoke, ssoStart, ssoComplete, and — as
// of contract 1.38 — ssoProviders, ssoStartOauth2, ssoCompleteOauth2,
// ssoCompleteHandoff.
//
// ── Why a separate class instead of methods on AxiamClient ─────────────────
// `AxiamClient` lives in the browser-safe `src/rest/` core, and CI's SC#1
// bundle-and-grep gate proves a `/rest` browser bundle pulls in zero Node-only
// code. These helpers need `node:crypto` (CSPRNG + SHA-256 for PKCE) and
// `jose` (ID-token verification), so hanging them off `AxiamClient` would drag
// both into every browser bundle. They therefore live on a Node-only
// `OidcClient` reached through the `axiam-sdk/node` subpath — the same shape
// the repo already uses for the gRPC-only operations (`AuthzGrpcClient`,
// `UserInfoGrpcClient`). §12 fixes the *method names*, not which object hosts
// them, so this is conformant; an SDK without a browser-bundle constraint
// (Rust, Python, Go, Java, Kotlin, C#, PHP) SHOULD put the nine methods
// directly on its existing client, as the plan's T2–T8 items say.
//
// Everything else is reuse, not reimplementation (§12 forbids forking):
//   * transport + §2 error mapping + §3 CSRF + §4 cookie jar + §5 tenant
//     header + §6 TLS  → the SharedSession/NodeSession axios instance;
//   * §9 single-flight refresh                → session.refreshGuard (§1 refresh); oidcRefresh: per-token map;
//   * §12.4 signature verification            → node/jwks.ts's verifier;
//   * §7/§12.5 redaction                      → core/sensitive.ts.

import { callbackMembers } from '../rest/federationLinks.js';
import { createHash, randomBytes, timingSafeEqual, type KeyObject } from 'node:crypto';
import type { AxiosRequestConfig, AxiosResponse } from 'axios';
import {
  AuthError,
  AxiamError,
  isOAuth2ErrorBody,
  mapHttpStatusToError,
  NetworkError,
  OAuthProtocolError,
  oauth2ErrorFromBody,
  sanitizeAxiosError,
  Sensitive,
} from '../core/index.js';
import { assertSecureUrl, uuidSegment } from '../core/url.js';
import { assertFiniteOption } from '../core/guardPolicy.js';
import { ValidationError } from '../management/errors.js';
import { retryAfterMs, retryableNetworkError, statusIsRetryable } from '../rest/bareTransport.js';
import { isOAuth2Endpoint, NO_REFRESH_REPLAY } from '../rest/interceptors.js';
import { withRetry } from '../rest/retry.js';
import { nodeTlsOptionsOf, type SharedSession, type SignIn } from '../rest/session.js';
import { createJwksVerifier, type JwksVerifier } from './jwks.js';
import { ACCEPTED_TOKEN_ALGS, resolveClockSkewSec, type IdTokenClaims } from './oidcIdToken.js';
import { installDeviceTokenInterceptor } from '../rest/interceptors.js';
import { idTokenAuthError } from './oidcIdToken.js';
import {
  CODE_CHALLENGE_METHOD_S256,
  computeCodeChallenge,
  generateCodeVerifier,
  randomUrlSafeToken,
} from './oidcPkce.js';
import type {
  AuthorizationRequest,
  IntrospectParams,
  IntrospectionResponseWire,
  IntrospectionResult,
  LoginClientCredentialsParams,
  LoginWithProviderIdTokenOptions,
  OidcBeginParams,
  OidcConfiguration,
  OidcExchangeParams,
  MtlsEndpointAliases,
  OidcRefreshParams,
  OidcStartResponseWire,
  OidcTokenSet,
  RevokeParams,
  SsoCompleteParams,
  SsoCompleteResult,
  SsoLoginSuccessResponseWire,
  SsoStartParams,
  SsoStartResult,
  FederationProvider,
  FederationProviderList,
  OAuth2StartResponseWire,
  PublicFederationProvidersResponseWire,
  SsoCompleteHandoffParams,
  SsoCompleteOauth2Params,
  SsoProvidersParams,
  SsoStartOauth2Params,
  TokenResponseWire,
  DeviceAuthorization,
  DeviceAuthorizationResponseWire,
  DeviceAuthorizeParams,
  DeviceLoginParams,
  DevicePollParams,
  ExchangedToken,
  LogoutUrlParams,
  TokenExchangeParams,
  TokenExchangeResponseWire,
  VerifiedLogoutToken,
  RequestedPermission,
  RequestingPartyToken,
  ResourceSet,
  ResourceSetWire,
  RptResponseWire,
  UmaChallenge,
  UmaExchangeTicketParams,
  OidcParParams,
  PushedAuthorizationRequest,
  PushedAuthorizationResponseWire,
  CibaAwaitParams,
  CibaClock,
  CibaInitiateParams,
  CibaInitiateResponse,
  CibaPingHeaders,
  CibaPollParams,
  CibaSigningAlg,
} from './oidcTypes.js';

/** Path of the OIDC discovery document, relative to the client base URL. */
export const DISCOVERY_PATH = '/.well-known/openid-configuration';

/** Path of the federation SSO step-1 endpoint. */
export const SSO_START_PATH = '/api/v1/auth/federation/oidc/start';

/** Path of the federation SSO step-2 (callback) endpoint. */
export const SSO_CALLBACK_PATH = '/api/v1/auth/federation/oidc/callback';

/** Path of the public provider-listing endpoint (contract 1.38). */
export const SSO_PROVIDERS_PATH = '/api/v1/auth/federation/providers';

/** Path of the plain-OAuth2 federation step-1 endpoint (contract 1.38). */
export const SSO_OAUTH2_START_PATH = '/api/v1/auth/federation/oauth2/start';

/** Path of the plain-OAuth2 federation step-2 (callback) endpoint (contract 1.38). */
export const SSO_OAUTH2_CALLBACK_PATH = '/api/v1/auth/federation/oauth2/callback';

/** Path of the handoff-code redemption endpoint (contract 1.38). */
export const SSO_HANDOFF_PATH = '/api/v1/auth/federation/handoff';

/**
 * Minimum — and default — discovery-cache TTL. CONTRACT.md §12.3 rule 6 sets
 * a floor of 5 minutes; a smaller configured value is raised to it.
 */
export const MIN_DISCOVERY_TTL_MS = 300_000;

/** `grant_type` of the device access-token request (RFC 8628 §3.4). */
export const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

/**
 * Polling interval used when the authorization response omits `interval`
 * (RFC 8628 §3.2, §14.2 rule 2). An SDK MUST NOT hard-code a faster floor.
 */
export const DEFAULT_POLL_INTERVAL_SECS = 5;

/**
 * Seconds added to the polling interval on each `slow_down` (§14.2 rule 1).
 * The increase is permanent and cumulative.
 */
export const SLOW_DOWN_INCREMENT_SECS = 5;

/** `grant_type` of an RFC 8693 exchange. */
export const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/**
 * The `actor_token_type` this SDK sends, and the `subject_token_type` a caller
 * names for the same-domain exchange of §15.1. There is no default: the type is
 * a required member of {@link TokenExchangeParams}.
 */
export const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

/**
 * A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
 *
 * @remarks
 * Pass it as {@link TokenExchangeParams.subjectTokenType} to exchange a partner
 * IdP's token. AXIAM also accepts {@link ACCESS_TOKEN_TYPE} for an external
 * issuer, and refuses refresh and ID token types **by name**.
 */
export const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

/** `grant_type` of the UMA ticket grant (UMA 2.0 §3.3.1, CONTRACT.md §20.1). */
export const UMA_TICKET_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:uma-ticket';

/** The scope that makes an access token a Protection API Token (§20.2 rule 1). */
export const UMA_PROTECTION_SCOPE = 'uma_protection';

/** The only `claim_token_format` AXIAM v1 accepts (§20.2 rule 2). */
export const UMA_CLAIM_TOKEN_FORMAT = 'urn:ietf:params:oauth:token-type:access_token';

/**
 * Parse a `WWW-Authenticate: UMA …` header value (CONTRACT.md §20.3).
 *
 * @remarks
 * **This deliberately does not exchange the ticket.** Parsing a challenge and
 * acting on it are separate decisions: the `as_uri` names an authorization
 * server this client has not necessarily chosen to trust, and auto-exchanging
 * would send the requesting party's `claimToken` to whatever host answered the
 * 403. The caller decides.
 *
 * @returns the parsed challenge, or `undefined` when the header is not a UMA
 * challenge.
 */
export function umaParseChallenge(header: string): UmaChallenge | undefined {
  const trimmed = header.trim();
  if (!trimmed.startsWith('UMA')) return undefined;
  const rest = trimmed.slice(3);
  // "UMA" alone is a valid, if useless, challenge; anything else must be
  // separated by whitespace so `UMAX realm="…"` is not read as UMA.
  if (rest.length > 0 && !/^\s/.test(rest)) return undefined;

  const challenge: UmaChallenge = {};
  for (const part of rest.split(',')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim().replace(/^"|"$/g, '');
    if (key === 'realm') challenge.realm = value;
    else if (key === 'as_uri') challenge.asUri = value;
    else if (key === 'ticket') challenge.ticket = new Sensitive(value);
  }
  return challenge;
}

/**
 * Format a `WWW-Authenticate: UMA` header value (§20.3, emit half).
 *
 * The resource-server side: having obtained a ticket from `umaRequestTicket`,
 * tell the caller where to redeem it.
 */
export function umaChallengeHeader(
  realm: string,
  asUri: string,
  ticket: Sensitive<string> | string,
): string {
  return `UMA realm="${realm}", as_uri="${asUri}", ticket="${exposeSecret(ticket)}"`;
}

/** Map the camelCase {@link ResourceSet} onto the snake_case wire shape. */
function toResourceSetWire(resource: ResourceSet): ResourceSetWire {
  return {
    name: resource.name,
    ...(resource.type !== undefined ? { type: resource.type } : {}),
    // Always sent, even when empty: an update replaces the scope list, and
    // omitting the key would leave the server's copy untouched (§20.2 rule 8).
    resource_scopes: resource.resourceScopes ?? [],
  };
}

/** Map the wire shape back onto {@link ResourceSet}. */
function fromResourceSetWire(wire: ResourceSetWire): ResourceSet {
  return {
    ...(wire._id != null ? { id: wire._id } : {}),
    name: wire.name,
    ...(wire.type != null ? { type: wire.type } : {}),
    resourceScopes: wire.resource_scopes ?? [],
  };
}

/**
 * The `events` member that distinguishes a logout token from an ID token
 * (OIDC Back-Channel Logout 1.0 §2.4).
 */
export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

/**
 * Maximum age accepted for a logout token's `iat`, in seconds. AXIAM issues
 * them with a 120 s lifetime; this bound is the same order and stops a token
 * captured from a mis-configured RP being replayed days later.
 */
export const MAX_LOGOUT_TOKEN_AGE_SECS = 300;

/** The claim shape of a back-channel logout token (§12.7.3). */
interface LogoutTokenClaims {
  iss?: string;
  aud?: string;
  iat?: number;
  exp?: number;
  jti?: string;
  sid?: string;
  sub?: string;
  events?: Record<string, unknown>;
  /** Never legitimately present — see `verifyLogoutToken`. */
  nonce?: string;
}

/**
 * The §14.2 polling schedule: the interval, and the deadline it stops at.
 *
 * @remarks
 * Exported so the arithmetic §14.2 rules 1, 2 and 4 describe can be tested
 * exhaustively and instantly. Driving it through a mock HTTP server would
 * test the transport rather than the rule, and would take a real half-minute
 * to assert one `slow_down`.
 *
 * @internal
 */
export class PollSchedule {
  #intervalSecs: number;
  #remainingSecs: number;
  /** A `Retry-After` still to be served by the next wait (§14.2 rule 9, contract 1.64). */
  #retryAfterSecs = 0;

  constructor(intervalSecs: number, expiresInSecs: number) {
    this.#intervalSecs = intervalSecs > 0 ? intervalSecs : DEFAULT_POLL_INTERVAL_SECS;
    this.#remainingSecs = expiresInSecs;
  }

  /** The current inter-poll delay, in seconds. */
  get intervalSecs(): number {
    return this.#intervalSecs;
  }

  /**
   * The delay before the next poll, in seconds: the interval, or the pending
   * `Retry-After` when that is longer (a minimum, §14.2 rule 9).
   */
  get waitSecs(): number {
    return Math.max(this.#intervalSecs, this.#retryAfterSecs);
  }

  /**
   * Record a `429 rate_limit_exceeded` (§14.2 rule 9, contract 1.64): the next
   * wait lasts at least `retryAfterSecs` and stands in for one interval. The
   * interval itself is **not** raised — only the `400 slow_down` does that.
   */
  rateLimited(retryAfterSecs: number | undefined): void {
    this.#retryAfterSecs = retryAfterSecs !== undefined && retryAfterSecs > 0 ? retryAfterSecs : 0;
  }

  /** Apply one `slow_down` (§14.2 rule 1): **cumulative, never reset.** */
  slowDown(): void {
    this.#intervalSecs += SLOW_DOWN_INCREMENT_SECS;
  }

  /**
   * Consume one interval's worth of the grant's remaining life.
   *
   * @returns `false` when the deadline has been reached, at which point the
   * caller MUST stop (§14.2 rule 4) — the deadline is authoritative even if
   * the server is still answering `authorization_pending`.
   */
  tick(): boolean {
    // A pending `Retry-After` is served once, in place of the interval; past
    // the deadline it is capped there (§14.2 rule 9), which ends the loop.
    const waitSecs = this.waitSecs;
    this.#retryAfterSecs = 0;
    if (waitSecs >= this.#remainingSecs) {
      this.#remainingSecs = 0;
      return false;
    }
    this.#remainingSecs -= waitSecs;
    return true;
  }
}

/**
 * The `Retry-After` of a `429 rate_limit_exceeded` poll, in milliseconds, kept
 * beside the error rather than on it so the public error type is unchanged.
 */
const POLL_RETRY_AFTER_MS = new WeakMap<OAuthProtocolError, number>();

/**
 * The §14.2 rule 9 reading of a device poll's `429` (contract 1.64, amended:
 * the status decides, not the body): an `OAuthProtocolError` with
 * `error == "rate_limit_exceeded"` whatever the body names — a bodiless `429`
 * from a proxy, or one saying `slow_down` as a server before 1.1.2 sent it,
 * included — with its `Retry-After` recorded in {@link POLL_RETRY_AFTER_MS}.
 * `undefined` for any other status, which keeps §2's mapping.
 */
function pollRateLimit(err: unknown): OAuthProtocolError | undefined {
  if (axiosStatus(err) !== 429) return undefined;
  const body = axiosBody(err);
  const description =
    body !== null && typeof body === 'object' && typeof (body as { error_description?: unknown }).error_description === 'string'
      ? (body as { error_description: string }).error_description
      : '';
  const response = (err as { response?: AxiosResponse }).response;
  const retryAfter = response ? retryAfterMs(response) : undefined;
  const limited = new OAuthProtocolError('rate_limit_exceeded', description, retryAfter);
  if (retryAfter !== undefined) POLL_RETRY_AFTER_MS.set(limited, retryAfter);
  return limited;
}

/** Await `ms` milliseconds. Extracted so tests can stub the timer. */
function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/** The `openid` scope, which every authorization request must carry (§12.1 rule 4). */
const OPENID_SCOPE = 'openid';

/**
 * The eight query parameters `oidcBegin` owns (§12.1 rule 5). Caller-supplied
 * `extraParams` may add to the authorization request but never override these.
 */
const RESERVED_AUTHORIZE_PARAMS = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
]);

/** The query parameter / pushed field that names the sign-in provider (§12.1 "`idp_hint`", contract 1.65). */
const IDP_HINT_PARAM = 'axiam_idp_hint';

/** The longest `idp_hint`, in UTF-8 bytes (§12.1 "`idp_hint`" rule 2). */
const IDP_HINT_MAX_BYTES = 256;

/** The grant type of native sign-in with a provider ID token (CONTRACT.md §37). */
export const PROVIDER_ID_TOKEN_GRANT_TYPE = 'urn:axiam:params:oauth:grant-type:provider-id-token';

/**
 * Refuse an `idp_hint` that is empty or over {@link IDP_HINT_MAX_BYTES} bytes
 * (§12.1 "`idp_hint`" rule 2) — and nothing else: no trimming, case-folding,
 * UUID parsing or lookup.
 */
function checkIdpHint(operation: string, hint: string): void {
  if (hint === '') {
    throw new ValidationError(operation, 400, `${operation}: idpHint must not be empty (CONTRACT.md §12.1)`, [
      { field: 'idpHint', message: 'must not be empty' },
    ]);
  }
  if (Buffer.byteLength(hint, 'utf8') > IDP_HINT_MAX_BYTES) {
    throw new ValidationError(
      operation,
      400,
      `${operation}: idpHint must be at most ${IDP_HINT_MAX_BYTES} bytes (CONTRACT.md §12.1)`,
      [{ field: 'idpHint', message: `must be at most ${IDP_HINT_MAX_BYTES} bytes` }],
    );
  }
}

/** Shape of a UUID, used to reject a slug where §12.3 rule 4 requires a UUID. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Configuration for {@link OidcClient}. */
export interface OidcClientOptions {
  /**
   * The relying party's OAuth2 `client_id`. Used on every grant and matched
   * against the ID token's `aud`/`azp` (§12.4 rule 4).
   */
  clientId: string;
  /**
   * The `client_secret` for a confidential client, held behind
   * {@link Sensitive} (§12.5). Omit for a public client — then it is never
   * added to a form body (§12.1 "MUST omit rather than send empty/null").
   *
   * `introspect` and `revoke` REQUIRE it: the server marks `client_secret`
   * non-nullable on both, so a public client cannot call them (§12.1 note 4).
   */
  clientSecret?: Sensitive<string> | string;
  /**
   * Default tenant UUID for the `tenant_id` query parameter the token,
   * introspection and revocation endpoints require. Falls back to the
   * session's configured `tenantId` when it was built in UUID form; a
   * slug-only client must pass `tenantId` per call (§12.3 rule 4).
   */
  tenantId?: string;
  /**
   * Discovery-cache TTL in milliseconds. Defaults to (and is floored at)
   * {@link MIN_DISCOVERY_TTL_MS} — §12.3 rule 6 forbids a TTL under 5 minutes.
   */
  discoveryTtlMs?: number;
  /**
   * Permitted ID-token and logout-token clock skew in seconds. Defaults to 60 and is clamped to
   * 60 — §12.4 rule 5 forbids configuring it higher.
   */
  clockSkewSec?: number;
}

/** A cached discovery document together with its expiry. */
interface CachedDiscovery {
  document: OidcConfiguration;
  expiresAt: number;
}

/**
 * Origin-keyed discovery cache with single-flight fetching
 * (CONTRACT.md §12.3 rule 6).
 *
 * @remarks
 * The key is the **normalized scheme + host + port** of the base URL the
 * document was fetched from, so a document fetched from one origin can never
 * be served for another (cross-issuer cache poisoning). The cache is *not*
 * keyed on the tenant, and — because each {@link OidcClient} owns its own
 * instance — it is not shared across tenants either, nor process-global.
 *
 * Single-flight uses the same mechanism §9 prescribes for TypeScript: a shared
 * `Promise` held in a map for the duration of the fetch, cleared on settle, so
 * N concurrent callers produce exactly one HTTP request and all receive the
 * same document (or the same failure).
 *
 * @internal
 */
class DiscoveryCache {
  readonly #documents = new Map<string, CachedDiscovery>();
  readonly #inFlight = new Map<string, Promise<OidcConfiguration>>();
  readonly #ttlMs: number;

  constructor(ttlMs: number) {
    this.#ttlMs = Math.max(ttlMs, MIN_DISCOVERY_TTL_MS);
  }

  async get(originKey: string, fetcher: () => Promise<OidcConfiguration>): Promise<OidcConfiguration> {
    const cached = this.#documents.get(originKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.document;
    }

    const pending = this.#inFlight.get(originKey);
    if (pending) {
      return pending;
    }

    const fetch = fetcher()
      .then((document) => {
        this.#documents.set(originKey, { document, expiresAt: Date.now() + this.#ttlMs });
        return document;
      })
      .finally(() => {
        this.#inFlight.delete(originKey);
      });
    this.#inFlight.set(originKey, fetch);
    return fetch;
  }
}

/**
 * Normalize a URL to its cache key: lowercased scheme and host with the port
 * always explicit (§12.3 rule 6). `https://IAM.example.com/` and
 * `https://iam.example.com:443/x` therefore share one key, while
 * `http://iam.example.com` gets its own.
 */
export function normalizeOrigin(url: string): string {
  const parsed = new URL(url);
  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const defaultPort = scheme === 'https' ? '443' : scheme === 'http' ? '80' : '';
  const port = parsed.port || defaultPort;
  return `${scheme}://${host}:${port}`;
}

/** Read a secret that the caller may have supplied wrapped or bare. */
function exposeSecret(value: Sensitive<string> | string): string {
  return typeof value === 'string' ? value : value.expose();
}

/**
 * The single-flight key of an `oidcRefresh` call: a SHA-256 digest of the resolved tenant UUID and the
 * refresh token. The raw token is never a map key.
 */
function refreshFlightKey(refreshToken: Sensitive<string> | string, resolvedTenantId: string): string {
  return createHash('sha256')
    .update(resolvedTenantId.toLowerCase())
    .update('\0')
    .update(exposeSecret(refreshToken))
    .digest('hex');
}

/** Pull the HTTP status off an axios-shaped error, if any. */
function axiosStatus(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { status?: number } }).response?.status;
  }
  return undefined;
}

/** Pull the parsed response body off an axios-shaped error, if any. */
function axiosBody(err: unknown): unknown {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { data?: unknown } }).response?.data;
  }
  return undefined;
}

/** Best-effort human-readable message from a parsed error body. */
function bodyMessage(body: unknown, fallback: string): string {
  if (body && typeof body === 'object') {
    const record = body as Record<string, unknown>;
    if (typeof record.error_description === 'string') {
      return record.error_description;
    }
    if (typeof record.message === 'string') {
      return record.message;
    }
  }
  return fallback;
}

/**
 * Map any failure from a §12 wire call onto the §2 taxonomy, routing
 * everything through the single `mapHttpStatusToError` source of truth so the
 * endpoint-qualified `OAuthProtocolError` rows apply (§12.3 rule 3).
 *
 * An error that is *already* an `AxiamError` is passed through untouched: the
 * rest/interceptors.ts response interceptor may have mapped it first (it does
 * exactly that for a 401 on an `/oauth2/*` path), and re-mapping would discard
 * the richer error it built.
 */
/** The non-empty `axiam_idp_hint` an `oidcBegin` URL carries, or `undefined` (D-N36). */
function beginUrlIdpHint(url: string): string | undefined {
  try {
    const value = new URL(url).searchParams.get(IDP_HINT_PARAM);
    return value === null || value === '' ? undefined : value;
  } catch {
    return undefined;
  }
}

/**
 * §12.1 rule 3 / §37.2 rule 12 (C165-14): an `/oauth2/*` POST never follows a redirect — a 307/308
 * would re-send the form, and its credentials, to the `Location` target. The `3xx` is a
 * `NetworkError` that names the status only (no `Location`, no axios cause: its config holds the form).
 */
function redirectRefused(operation: string, status: number): NetworkError {
  return new NetworkError(`${operation}: the server answered HTTP ${status}; a redirect is never followed (CONTRACT.md §12.1 rule 3)`);
}

function mapOidcError(err: unknown, url: string, fallbackMessage: string): AxiamError {
  if (err instanceof AxiamError) {
    return err;
  }
  const status = axiosStatus(err);
  if (status !== undefined && status >= 300 && status < 400) {
    return redirectRefused(fallbackMessage, status);
  }
  if (status !== undefined) {
    const body = axiosBody(err);
    return mapHttpStatusToError(status, bodyMessage(body, fallbackMessage), { url, body, cause: err });
  }
  return new NetworkError(fallbackMessage, sanitizeAxiosError(err));
}

/**
 * Map an error from the **uma-ticket grant**, where `access_denied` arrives as
 * HTTP **403** (UMA 2.0 §3.3.6) rather than the 400 every other OAuth2 error
 * uses.
 *
 * @remarks
 * §20.4 requires dispatching on the `error` field rather than the status, so
 * that the code reaches the caller whichever status carries it. This is kept
 * local to the ticket grant on purpose: {@link mapHttpStatusToError}'s §2 rows
 * apply the OAuth2 mapping to 400/401 only, and widening that globally would
 * change how every OAuth2 endpoint's 403 is reported — a cross-cutting change
 * this grant does not need and did not ask for. An ordinary REST 403 keeps
 * mapping to `AuthzError`.
 */
function mapUmaGrantError(err: unknown, url: string, fallbackMessage: string): AxiamError {
  if (err instanceof AxiamError) {
    return err;
  }
  const body = axiosBody(err);
  if (axiosStatus(err) === 403 && isOAuth2ErrorBody(body)) {
    return new OAuthProtocolError(body.error, body.error_description);
  }
  return mapOidcError(err, url, fallbackMessage);
}

/**
 * Refuse an `mtls_endpoint_aliases` entry that cannot carry a client
 * certificate (CONTRACT.md §21.3.1 vector C, contract 1.43).
 *
 * Falling back to the top-level endpoint looks like the safe answer and is the
 * dangerous one: the caller asked to authenticate with a certificate, the
 * operator published something unusable, and sending the certificate to the
 * front-channel host authenticates nothing while appearing to work.
 *
 * Two defects, each a refusal on its own:
 *
 *   * **Not an absolute URL.** A relative alias resolves against nothing the
 *     client holds, and the base that might seem obvious — the issuer's host —
 *     is precisely the host the alias exists to name a different one from.
 *   * **A scheme weaker than the endpoint it replaces.** An alias substitutes
 *     for exactly one top-level endpoint, so that is what it is compared
 *     against. `https` → `http` is a downgrade; `http` → `http` is a
 *     development deployment, which AXIAM's own `build_mtls_aliases` supports
 *     and this suite's harness is.
 *
 * @throws AuthError — not `NetworkError`, and the difference is not cosmetic.
 * Nothing failed in transport: the server published a document this client
 * cannot use, which is the same taxonomy as a document advertising no endpoint
 * at all (see `oidcDeviceAuthorize`). It also matters operationally, because
 * §16.3 retries `NetworkError` and only `NetworkError` — the other choice would
 * have attempted a permanent, deterministic misconfiguration three times and
 * reported it as a transient one.
 */
export function assertUsableMtlsAlias(alias: string, replaces: string | undefined): void {
  let parsed: URL;
  try {
    parsed = new URL(alias);
  } catch {
    throw new AuthError(
      `mtls_endpoint_aliases publishes ${JSON.stringify(alias)}, which is not an absolute URL. ` +
        'Refusing rather than falling back to the top-level endpoint: this call presents a ' +
        'client certificate, and sending it to the front-channel host would authenticate ' +
        'nothing while appearing to work.',
    );
  }
  let replacedIsTls = false;
  if (replaces !== undefined) {
    try {
      replacedIsTls = new URL(replaces).protocol === 'https:';
    } catch {
      replacedIsTls = false;
    }
  }
  if (replacedIsTls && parsed.protocol !== 'https:') {
    throw new AuthError(
      `mtls_endpoint_aliases publishes ${JSON.stringify(alias)}, whose scheme is ` +
        `${JSON.stringify(parsed.protocol)}, in place of an https endpoint. That is a ` +
        'downgrade, and mutual TLS over cleartext is a contradiction; refusing rather than ' +
        'falling back to the top-level endpoint.',
    );
  }
}

// ---------------------------------------------------------------------------
// §33 CIBA — module-level definitions (contract 1.58)
// ---------------------------------------------------------------------------

/** `grant_type` of the CIBA token request (CIBA Core §10.1). */
export const CIBA_GRANT_TYPE = 'urn:openid:params:grant-type:ciba';

/** The interval used when the initiate response carries none (§33.7 rule 2). */
export const DEFAULT_CIBA_INTERVAL_SECS = 5;

/** Seconds added to the interval per `slow_down`, permanently and cumulatively (§33.7 rule 3). */
export const CIBA_SLOW_DOWN_INCREMENT_SECS = 5;

/** The lifetime of a signed request this SDK mints: five minutes, inside the server's sixty-minute bound on `exp − nbf` (§33.2). */
export const SIGNED_REQUEST_LIFETIME_SECS = 300;

const CIBA_SIGNING_ALGS: ReadonlySet<string> = new Set(['PS256', 'ES256', 'EdDSA']);

/**
 * The `NetworkError`s `cibaAwait` may wait out (§33.7 rule 5): a transport
 * failure, or a `408` / `429` / `5xx` that survived §16's retries inside
 * `cibaPoll`. A bodiless `400` is a `NetworkError` too (§2), but a decisive
 * one, and is not in here.
 */
const TRANSIENT_POLL_FAILURES = new WeakSet<NetworkError>();

function transient(error: NetworkError): NetworkError {
  TRANSIENT_POLL_FAILURES.add(error);
  return error;
}

/** The real clock: `Date.now` and `setTimeout`. */
const SYSTEM_CIBA_CLOCK: CibaClock = { now: () => Date.now(), sleep };

/** The deadline a polling loop hands the poll under it: a clock instant and the clock it is read on. */
interface PollDeadline {
  deadline: number;
  clock: CibaClock;
}

/**
 * The §16 retry of a poll inside a loop's deadline (§14.2 rule 4, §34.2 P10; C164-36): `admit`
 * refuses a wait — the jittered backoff floored at `Retry-After`, as `withRetry` computed it —
 * that would reach the deadline, before the retry is announced to telemetry or sent, by raising
 * the typed `expired_token`; `sleepFn` serves an admitted wait on the loop's clock.
 */
function deadlineBoundedRetry(
  bound: PollDeadline,
  what: string,
): { admit: (ms: number) => void; sleepFn: (ms: number) => Promise<void> } {
  return {
    admit: (ms) => {
      if (bound.clock.now() + ms >= bound.deadline) {
        throw new OAuthProtocolError(
          'expired_token',
          `the ${what} expired before it was decided (client-side deadline from expires_in; CONTRACT.md §14.2 rule 4, §34.2 P10)`,
        );
      }
    },
    sleepFn: (ms) => bound.clock.sleep(ms),
  };
}

/**
 * Whether `err` is the `access_denied` answer — at a CIBA (or device) poll,
 * the user refused (§33.4). Distinct from {@link isExpiredToken}.
 */
export function isAccessDenied(err: unknown): err is OAuthProtocolError {
  return err instanceof OAuthProtocolError && err.error === 'access_denied';
}

/**
 * Whether `err` is the `expired_token` answer — nobody decided in time. Raised
 * by the server, and locally by `cibaAwait` when it reaches the request's
 * deadline (§33.4, §33.7 rule 4).
 */
export function isExpiredToken(err: unknown): err is OAuthProtocolError {
  return err instanceof OAuthProtocolError && err.error === 'expired_token';
}

function cibaRefusal(operation: string, field: string, message: string): ValidationError {
  return new ValidationError(operation, 400, `${operation}: ${field}: ${message} (CONTRACT.md §33)`, [
    { field, message },
  ]);
}

/** What a {@link CibaRequestSigner} renders as: the algorithm and `kid`, never the key. */
export interface CibaSignerDescription {
  /** The algorithm the signer signs under. */
  alg: CibaSigningAlg;
  /** The `kid` it puts in the JWS header, if any. */
  kid?: string;
}

/** The signing key a {@link CibaRequestSigner} accepts: a PKCS#8 PEM, or a private `KeyObject` / `CryptoKey`. */
export type CibaSigningKey = Sensitive<string> | KeyObject | CryptoKey;

const NODE_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

/**
 * The key and algorithm for CIBA's signed request form (§33.2, CIBA Core
 * §7.1.1). Both are the caller's: there is no default for either, and the SDK
 * signs under exactly the algorithm given — the one the client registered as
 * `backchannel_authentication_request_signing_alg`.
 *
 * @remarks
 * Signing uses `jose` (PS256, ES256 and EdDSA). The key is held privately and
 * appears in no rendering: `String()`, `JSON.stringify` and `util.inspect` show
 * the algorithm and `kid` only.
 */
export class CibaRequestSigner {
  readonly #alg: CibaSigningAlg;
  readonly #key: Sensitive<KeyObject | CryptoKey>;
  readonly #kid: string | undefined;

  private constructor(alg: CibaSigningAlg, key: KeyObject | CryptoKey, kid: string | undefined) {
    this.#alg = alg;
    this.#key = new Sensitive(key);
    this.#kid = kid;
  }

  /**
   * A signer from a private key and the algorithm it signs under.
   *
   * @param alg `PS256`, `ES256` or `EdDSA` — required, never defaulted.
   * @param key a PKCS#8 PEM (wrapped in `Sensitive`), or a private `KeyObject` / `CryptoKey`.
   * @param kid the `kid` to put in the JWS header, if the client's JWKS names one.
   * @throws ValidationError (local, before any request) when `alg` is not one
   *   of the three, or the key is empty, not a private key, or one that cannot
   *   sign under `alg` — proved by signing a probe.
   */
  static async create(alg: CibaSigningAlg, key: CibaSigningKey, kid?: string): Promise<CibaRequestSigner> {
    const refuse = (): ValidationError =>
      cibaRefusal(
        'ciba_initiate',
        'signing_key',
        'the key is not a private key that signs under the given algorithm (PS256, ES256 or EdDSA)',
      );
    if (!CIBA_SIGNING_ALGS.has(alg)) throw refuse();
    const jose = await import('jose');
    let material: KeyObject | CryptoKey;
    try {
      if (key instanceof Sensitive) {
        const pem = key.expose();
        if (typeof pem !== 'string' || pem.trim() === '') throw new Error('empty');
        material = (await jose.importPKCS8(pem, alg)) as KeyObject | CryptoKey;
      } else if (key && typeof key === 'object') {
        material = key;
      } else {
        throw new Error('no key');
      }
      // A key that parses is not yet a key for this algorithm: prove it signs.
      await new jose.SignJWT({ probe: true }).setProtectedHeader({ alg }).sign(material);
    } catch {
      throw refuse();
    }
    return new CibaRequestSigner(alg, material, kid);
  }

  /** The algorithm this signer uses. */
  get alg(): CibaSigningAlg {
    return this.#alg;
  }

  /** The `kid` it puts in the header, if any. */
  get kid(): string | undefined {
    return this.#kid;
  }

  /** @internal — sign `claims` as a compact JWS under this signer's algorithm. */
  async sign(claims: Record<string, unknown>): Promise<Sensitive<string>> {
    const jose = await import('jose');
    const header: { alg: string; kid?: string } = { alg: this.#alg };
    if (this.#kid !== undefined) header.kid = this.#kid;
    return new Sensitive(await new jose.SignJWT(claims).setProtectedHeader(header).sign(this.#key.expose()));
  }

  /** `CibaRequestSigner(<alg>)` — never the key. */
  toString(): string {
    return `CibaRequestSigner(${this.#alg})`;
  }

  /** `{ alg, kid }` — never the key. */
  toJSON(): CibaSignerDescription {
    return { alg: this.#alg, ...(this.#kid !== undefined ? { kid: this.#kid } : {}) };
  }

  /** The same as {@link toJSON}, for `console.log` / `util.inspect`. */
  [NODE_INSPECT_CUSTOM](): string {
    return `CibaRequestSigner ${JSON.stringify(this.toJSON())}`;
  }
}

/** The plain form's authentication-request members, exactly those set (§33.2). */
function cibaMembers(params: CibaInitiateParams): Array<[string, string]> {
  const out: Array<[string, string]> = [['scope', params.scope]];
  if (params.loginHint !== undefined) out.push(['login_hint', params.loginHint]);
  if (params.idTokenHint !== undefined) out.push(['id_token_hint', params.idTokenHint]);
  if (params.bindingMessage !== undefined) out.push(['binding_message', params.bindingMessage]);
  if (params.requestedExpiry !== undefined) out.push(['requested_expiry', String(params.requestedExpiry)]);
  if (params.acrValues !== undefined) out.push(['acr_values', params.acrValues]);
  if (params.resource !== undefined) out.push(['resource', params.resource]);
  if (params.delivery?.mode === 'ping') {
    out.push(['client_notification_token', params.delivery.clientNotificationToken.expose()]);
  }
  return out;
}

/** Parse a response body axios left as text; `undefined` when it is not JSON. */
function jsonBody(data: unknown): unknown {
  if (typeof data !== 'string') return data;
  try {
    return JSON.parse(data);
  } catch {
    return undefined;
  }
}

/** Map a non-2xx `/oauth2/*` answer: `error` at any status is an `OAuthProtocolError` (§33.4); otherwise §2. */
function cibaError(operation: string, response: AxiosResponse): AxiamError {
  if (response.status >= 300 && response.status < 400) return redirectRefused(operation, response.status);
  return (
    oauth2ErrorFromBody(jsonBody(response.data), response.status === 429 ? retryAfterMs(response) : undefined) ??
    mapHttpStatusToError(response.status, `${operation}: HTTP ${response.status}`)
  );
}

/** The `Authorization` header values of a ping, in any accepted header shape. */
function authorizationValues(headers: CibaPingHeaders): string[] {
  const out: string[] = [];
  const isAuth = (name: unknown): boolean => typeof name === 'string' && name.toLowerCase() === 'authorization';
  if (Array.isArray(headers) && headers.every((h) => typeof h === 'string')) {
    // Node's rawHeaders: [name, value, name, value, …].
    const flat = headers as readonly string[];
    for (let i = 0; i + 1 < flat.length; i += 2) if (isAuth(flat[i])) out.push(flat[i + 1]!);
    return out;
  }
  if (headers !== null && typeof headers === 'object' && Symbol.iterator in headers) {
    for (const entry of headers as Iterable<readonly [string, string]>) {
      if (Array.isArray(entry) && isAuth(entry[0])) out.push(String(entry[1]));
    }
    return out;
  }
  for (const [name, value] of Object.entries(headers as Record<string, string | readonly string[] | undefined>)) {
    if (!isAuth(name) || value === undefined) continue;
    if (Array.isArray(value)) out.push(...(value as readonly string[]).map(String));
    else out.push(String(value));
  }
  return out;
}

/**
 * The OIDC / SSO relying-party client (CONTRACT.md §12).
 *
 * @remarks
 * Build one with {@link createOidcClient}, passing the same session your
 * `AxiamClient` uses so the cookie jar (§4), TLS configuration (§6), tenant
 * header (§5) and single-flight refresh guard (§9) are shared rather than
 * duplicated.
 *
 * **The caller owns the login state.** `oidcBegin` returns `state`, `nonce`
 * and `codeVerifier`; this class stores none of them (§12.3 rule 1). Keep them
 * in your own HTTP session — or use {@link MemoryOidcStateStore} together with
 * the `oidcLoginHandlers` glue from `axiam-sdk/middleware`, which does that
 * bookkeeping for you.
 *
 * @example
 * ```ts
 * const session = createNodeSession({ baseUrl, tenantId });
 * const oidc = createOidcClient(session, { clientId: 'my-app', clientSecret: secret });
 *
 * // 1. redirect the browser
 * const configuration = await oidc.oidcDiscover();
 * const request = oidc.oidcBegin({ configuration, redirectUri, scope: 'openid profile' });
 * // …store request.state / request.nonce / request.codeVerifier in your session…
 * res.redirect(request.url);
 *
 * // 2. on the callback, having checked the returned `state` matches
 * const tokens = await oidc.oidcExchange({
 *   code, codeVerifier: request.codeVerifier, nonce: request.nonce, redirectUri,
 * });
 * console.log(tokens.idClaims?.sub);   // validated ID-token subject
 * ```
 */
export class OidcClient {
  readonly #session: SharedSession;
  readonly #options: OidcClientOptions;
  readonly #discoveryCache: DiscoveryCache;
  /** One verifier per `jwks_uri` — the same node/jwks.ts implementation the §10 middleware uses. */
  readonly #verifiers = new Map<string, JwksVerifier>();
  /**
   * In-flight `oidcRefresh` calls, one per refresh token (§9 rule 2: a burst is the callers of ONE
   * token). Keyed by {@link refreshFlightKey}, a SHA-256 digest, never the raw token. A key's slot is
   * removed once its flight has settled.
   */
  readonly #pendingRefresh = new Map<string, Promise<OidcTokenSet>>();

  /** @internal Test hook: the number of occupied single-flight slots. */
  _pendingRefreshSlots(): number {
    return this.#pendingRefresh.size;
  }

  constructor(session: SharedSession, options: OidcClientOptions) {
    // A non-finite skew is a configuration fault: refuse it here, where the
    // error names the option, rather than at the first token it would have
    // let through unexpired (see `resolveClockSkewSec`).
    if (options.clockSkewSec !== undefined) {
      resolveClockSkewSec(options.clockSkewSec);
    }
    this.#session = session;
    this.#options = options;
    assertFiniteOption('createOidcClient', 'discoveryTtlMs', options.discoveryTtlMs);
    this.#discoveryCache = new DiscoveryCache(options.discoveryTtlMs ?? MIN_DISCOVERY_TTL_MS);
  }

  // -------------------------------------------------------------------------
  // 1. oidcDiscover
  // -------------------------------------------------------------------------

  /**
   * `GET /.well-known/openid-configuration` (§12.1) — fetch the OIDC discovery
   * document, cached per origin with a ≥5-minute TTL and single-flight
   * de-duplication of concurrent calls (§12.3 rule 6).
   *
   * The document's own `issuer` is authoritative for ID-token validation and
   * may legitimately differ from `baseUrl` behind a proxy, so a mismatch is
   * never treated as an error.
   */
  async oidcDiscover(): Promise<OidcConfiguration> {
    this.#session.ensureOpen();
    const originKey = normalizeOrigin(this.#session.baseUrl);
    return this.#discoveryCache.get(originKey, async () => {
      // §12.1 rule 3: discovery needs no credential, so it is given none.
      const response = await this.#get<OidcConfiguration>(DISCOVERY_PATH, 'oidc discovery request failed', {
        ...this.#session.noCredentialsConfig(),
        axiamDetached: true,
      } as AxiosRequestConfig);
      return response.data;
    });
  }

  /** The caller's document or the discovered one, on a client that is open (§18.1 rule 4). */
  async #configuration(given: OidcConfiguration | undefined): Promise<OidcConfiguration> {
    this.#session.ensureOpen();
    return given ?? (await this.oidcDiscover());
  }

  // -------------------------------------------------------------------------
  // 2. oidcBegin
  // -------------------------------------------------------------------------

  /**
   * Build an authorization request (§12.1) — **pure local computation, no
   * network I/O**.
   *
   * Generates a 32-byte CSPRNG `state` and `nonce` (base64url, unpadded) and a
   * fresh PKCE verifier/challenge pair using **S256 only** — `plain` is not
   * implemented anywhere in this SDK. The URL is built from the discovery
   * document's `authorization_endpoint` with exactly the eight parameters
   * §12.1 rule 5 mandates, plus any `extraParams` the caller adds and, when
   * `idpHint` is set, the one `axiam_idp_hint` (contract 1.65).
   *
   * Nothing is stored: persist the returned `state`, `nonce` and
   * `codeVerifier` yourself (§12.3 rule 1).
   *
   * @throws Error when `extraParams` tries to override one of the eight
   *   SDK-owned parameters — a programming error, caught at call time.
   * @throws ValidationError when `idpHint` is empty or over 256 UTF-8 bytes;
   *   no URL is built.
   */
  oidcBegin(params: OidcBeginParams): AuthorizationRequest {
    if (params.idpHint !== undefined) checkIdpHint('oidcBegin', params.idpHint);
    const state = randomUrlSafeToken();
    const nonce = randomUrlSafeToken();
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = computeCodeChallenge(codeVerifier.expose());

    const scope = normalizeScope(params.scope);
    const target = assertSecureUrl('authorization_endpoint', params.configuration.authorization_endpoint);
    const query = new URLSearchParams(target.search);

    for (const [key, value] of Object.entries(params.extraParams ?? {})) {
      if (RESERVED_AUTHORIZE_PARAMS.has(key)) {
        throw new Error(
          `oidcBegin: extraParams may not override the SDK-owned authorization parameter "${key}" (CONTRACT.md §12.1 rule 5).`,
        );
      }
      // §12.1 "`idp_hint`" rule 3: the input is the single source. A same-named
      // extra is dropped when it is set, and passes through (once) when it is not.
      if (key === IDP_HINT_PARAM && params.idpHint !== undefined) continue;
      query.set(key, value);
    }

    query.set('response_type', 'code');
    query.set('client_id', this.#options.clientId);
    query.set('redirect_uri', params.redirectUri);
    query.set('scope', scope);
    query.set('state', state);
    query.set('nonce', nonce);
    query.set('code_challenge', codeChallenge);
    query.set('code_challenge_method', CODE_CHALLENGE_METHOD_S256);
    if (params.idpHint !== undefined) query.set(IDP_HINT_PARAM, params.idpHint);

    // URLSearchParams serializes a space as '+', which is legal in a query
    // string but not RFC 3986 percent-encoding; §12.1 rule 5 asks for the
    // latter, so spaces become %20. Every other character is already
    // percent-encoded correctly by URLSearchParams.
    target.search = query.toString().replace(/\+/g, '%20');

    return { url: target.toString(), state, nonce, codeVerifier };
  }

  // -------------------------------------------------------------------------
  // 3. oidcExchange
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/token` with `grant_type=authorization_code` (§12.1) —
   * exchange an authorization code for a token set, validating the returned
   * ID token in full before returning.
   *
   * The `nonce` argument is mandatory: this grant always requests the `openid`
   * scope, so §12.4 rule 6 always applies. If **any** §12.4 rule fails, the
   * whole token set is discarded and `AuthError` is raised with the matching
   * reason code — the access and refresh tokens from the same response are
   * never returned (§12.4 rule 7).
   */
  async oidcExchange(params: OidcExchangeParams): Promise<OidcTokenSet> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', 'authorization_code');
    form.set('code', params.code);
    form.set('code_verifier', exposeSecret(params.codeVerifier));
    form.set('redirect_uri', params.redirectUri);
    form.set('client_id', this.#options.clientId);
    this.#appendClientSecret(form);

    const wire = await this.#postToken(configuration, form, params.tenantId);
    // This exchange asked for openid: an answer without an id_token would skip the signature,
    // audience and nonce checks (§12.4), so none of it is used.
    if (!wire.id_token) {
      throw idTokenAuthError('id_token_missing', 'the code exchange returned no id_token');
    }
    return this.#toTokenSet(wire, configuration, params.nonce);
  }

  // -------------------------------------------------------------------------
  // 4. oidcRefresh
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/token` with `grant_type=refresh_token` (§12.1) — refresh an
   * {@link OidcTokenSet}, single-flight per refresh token (§9).
   *
   * @remarks
   * This is a **distinct operation** from `AxiamClient.refresh()`, which drives
   * the cookie/opaque-token session path at `POST /api/v1/auth/refresh`. The
   * two are never merged or aliased and neither falls back to the other
   * (§12.1), and they do not share a lock: the single-flight here is keyed per
   * refresh token, so refreshes of different tokens run concurrently.
   *
   * Concurrent `oidcRefresh` calls presenting the SAME refresh token (and
   * tenant) collapse into one HTTP request and all receive the same token set
   * — §9 rule 2's result sharing. A different token gets its own request and
   * its own result.
   *
   * An `id_token` in the response is validated against §12.4 rules 1–5 and 7;
   * rule 6 (nonce) is skipped, since OIDC Core §12.2 does not require a nonce
   * in a refresh-issued ID token.
   */
  oidcRefresh(params: OidcRefreshParams): Promise<OidcTokenSet> {
    // Only a caller presenting the SAME refresh token (and tenant) joins; a different token gets its
    // own wire call and its own result (§9 rules 2 and 6d).
    // The tenant is the RESOLVED one (§12.3 rule 4: the explicit argument, else the client default), so
    // an explicit tenant equal to the default and an omitted one share a flight: a second wire call
    // with the same rotating token would be a replay. A tenant that cannot be resolved rejects as before.
    // Resolved and canonicalised (lower-case) ONCE; that one value keys the flight AND goes on the wire,
    // so a change of the client's defaults in between cannot give the key one tenant and the request another.
    let tenantId: string;
    let key: string;
    try {
      tenantId = this.#resolveTenantId(params.tenantId).toLowerCase();
      key = refreshFlightKey(params.refreshToken, tenantId);
    } catch (err) {
      return Promise.reject(err);
    }
    const existing = this.#pendingRefresh.get(key);
    if (existing) {
      return existing;
    }
    const pending = this.#refreshFlight({ ...params, tenantId });
    this.#pendingRefresh.set(key, pending); // published strictly before it can be vacated
    const clear = (): void => {
      // Identity-checked: never vacate a different, still-live flight's slot.
      if (this.#pendingRefresh.get(key) === pending) {
        this.#pendingRefresh.delete(key);
      }
    };
    pending.then(clear, clear);
    return pending;
  }

  // -------------------------------------------------------------------------
  // 5. loginClientCredentials
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) —
   * service-account machine-to-machine login.
   *
   * Requests no `openid` scope, so the response carries no `id_token`. Pass
   * `adoptAsCredential: true` to additionally use the returned access token as
   * this session's bearer credential for subsequent REST calls (§12.1, a MAY).
   *
   * @throws AuthError when no `clientSecret` is configured — this grant cannot
   *   be performed by a public client.
   */
  async loginClientCredentials(params: LoginClientCredentialsParams = {}): Promise<OidcTokenSet> {
    if (!params.adoptAsCredential) {
      return this.#clientCredentials(params);
    }
    // An adoption is a sign-in: a logout, close or later-started sign-in overtakes it.
    return this.#session.changeCredentials(async (signIn) => {
      const tokenSet = await this.#clientCredentials(params, signIn);
      // A session made without `AxiamClient` has no bearer interceptor of its own yet.
      installDeviceTokenInterceptor(this.#session.axios, this.#session);
      this.#session.adoptBearer(signIn, tokenSet.accessToken, 'client');
      return tokenSet;
    });
  }

  async #clientCredentials(params: LoginClientCredentialsParams, signIn?: SignIn): Promise<OidcTokenSet> {
    const configuration = await this.#configuration(params.configuration);
    if (signIn) this.#session.requireLive(signIn); // §9 rule 9: overtaken during discovery
    const form = new URLSearchParams();
    form.set('grant_type', 'client_credentials');
    form.set('client_id', this.#options.clientId);
    form.set('client_secret', this.#requireClientSecret('loginClientCredentials'));
    if (params.scope !== undefined) {
      form.set('scope', params.scope);
    }

    const wire = await this.#postToken(configuration, form, params.tenantId);
    // No nonce: rule 6 does not apply to this grant (§12.4 rule 6).
    const tokenSet = await this.#toTokenSet(wire, configuration, undefined);
    return tokenSet;
  }

  // -------------------------------------------------------------------------
  // §37 loginWithProviderIdToken
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/token` with
   * `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`
   * (CONTRACT.md §37, contract 1.65) — sign a native-app user in with the ID
   * token a Google, Apple or Facebook Limited Login SDK produced.
   *
   * @param provider - The provider's UUID or its `provider_slug`, sent verbatim:
   *   never trimmed, case-folded, resolved or looked up. A provider *kind* name
   *   (`google`) is not accepted here unless the operator also chose it as the
   *   slug (§37.2 rule 2).
   * @param idToken - The provider's ID token (a credential; wrapped or bare).
   * @param nonce - The **raw** nonce, byte for byte: the provider's SDK was
   *   given `SHA-256(raw)` as hexadecimal (`nativeNonce()` produces the
   *   pair). Never hashed, replaced or generated here (§37.2 rule 3).
   * @param options - `scopes`, `resource`, `tenantId`, `configuration`.
   *
   * @remarks
   * **Never retried** — not on a status, a `429` or a transport failure: the
   * provider's token is single-use across the deployment (§37.2 rule 10). An
   * `invalid_grant` is the server's one generic answer to every refusal of the
   * token and is neither retried nor refined; the recovery is a **fresh**
   * provider token with a **fresh** nonce. A transport failure after the
   * request left is indeterminate and surfaces as `NetworkError`.
   *
   * No `openid` or other scope is added: omit `scopes` and the response carries
   * no `id_token`. This is not token exchange (§15) and never falls back to it
   * or to a browser flow. A public client sends `client_id` alone; a client
   * configured with a `clientSecret` sends it in the body.
   *
   * The result is the ordinary {@link OidcTokenSet}; an `id_token`, when
   * present, is validated under §12.4 with the raw `nonce` as the expected
   * nonce. As with `deviceLogin`, the token set is **returned and not
   * adopted** as this client's credential (§37.2 rule 9).
   *
   * Neither the ID token nor the raw nonce is logged, put in an error, or kept
   * after the call returns; hold the raw nonce only for the length of the
   * attempt.
   *
   * @throws ValidationError (local, no request) for an empty `provider`,
   *   `idToken` or `nonce`.
   * @throws AuthError (local, no request) for a slug-only client (§12.3 rule 4).
   * @throws OAuthProtocolError for a body carrying `error`, at any status.
   * @throws NetworkError for a transport failure or a body-less `5xx`.
   *
   * @example
   * ```ts
   * const { raw, hashed } = nativeNonce();
   * const idToken = await providerSdk.signIn({ nonce: hashed });
   * const tokens = await oidc.loginWithProviderIdToken('corp-google', idToken, raw, {
   *   scopes: ['openid', 'profile'],
   * });
   * ```
   */
  async loginWithProviderIdToken(
    provider: string,
    idToken: Sensitive<string> | string,
    nonce: Sensitive<string> | string,
    options: LoginWithProviderIdTokenOptions = {},
  ): Promise<OidcTokenSet> {
    const operation = 'loginWithProviderIdToken';
    const refuse = (field: string): ValidationError =>
      new ValidationError(operation, 400, `${operation}: ${field} must not be empty (CONTRACT.md §37.2 rule 4)`, [
        { field, message: 'must not be empty' },
      ]);
    const idTokenValue = typeof idToken === 'string' ? idToken : idToken.expose();
    const nonceValue = typeof nonce === 'string' ? nonce : nonce.expose();
    if (provider === '') throw refuse('provider');
    if (idTokenValue === '') throw refuse('idToken');
    if (nonceValue === '') throw refuse('nonce');
    // §37.1: a slug-only client is refused before any wire call — discovery included.
    this.#resolveTenantId(options.tenantId);

    const configuration = await this.#configuration(options.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', PROVIDER_ID_TOKEN_GRANT_TYPE);
    form.set('client_id', this.#options.clientId);
    form.set('provider', provider);
    form.set('id_token', idTokenValue);
    form.set('nonce', nonceValue);
    // §37.2 rule 7: only what the caller named — no `openid`, never an empty `scope=`.
    if (options.scopes !== undefined && options.scopes.length > 0) {
      form.set('scope', options.scopes.join(' '));
    }
    if (options.resource !== undefined) {
      form.set('resource', options.resource);
    }
    this.#appendClientSecret(form);

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), options.tenantId);
    // One request, every status resolved so the `error` member decides (§37.3), and a
    // transport failure carrying no axios cause (its `config` holds this form).
    const response = await this.#postCibaForm(url, form, operation);
    if (response.status < 200 || response.status >= 300) {
      throw cibaError(operation, response);
    }
    // §12.4 with the RAW nonce (§37.2 rule 8): AXIAM's ID token carries it as sent.
    return this.#toTokenSet(response.data as TokenResponseWire, configuration, nonceValue);
  }

  // -------------------------------------------------------------------------
  // 6. introspect
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/introspect` (RFC 7662, §12.1) — ask the server whether a
   * token is active and, if so, for its metadata.
   *
   * Requires confidential-client credentials (§12.1 note 4). A `401` here is a
   * *client-credential* failure surfaced as `OAuthProtocolError`; it never
   * enters the §9 refresh guard, because refreshing the user session cannot
   * fix a bad `client_secret` (§12.3 rule 3).
   *
   * @throws AuthError when no `clientSecret` is configured.
   */
  async introspect(params: IntrospectParams): Promise<IntrospectionResult> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('token', exposeSecret(params.token));
    form.set('client_id', this.#options.clientId);
    form.set('client_secret', this.#requireClientSecret('introspect'));
    if (params.tokenTypeHint !== undefined) {
      form.set('token_type_hint', params.tokenTypeHint);
    }

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'introspection_endpoint'), params.tenantId);
    const response = await this.#postForm<IntrospectionResponseWire>(url, form, 'introspect request failed');
    const wire = response.data;
    return {
      active: wire.active,
      ...(wire.sub != null ? { sub: wire.sub } : {}),
      ...(wire.client_id != null ? { clientId: wire.client_id } : {}),
      ...(wire.scope != null ? { scope: wire.scope } : {}),
      ...(wire.token_type != null ? { tokenType: wire.token_type } : {}),
      ...(wire.exp != null ? { exp: wire.exp } : {}),
      ...(wire.iat != null ? { iat: wire.iat } : {}),
      ...(wire.cnf != null ? { cnf: wire.cnf } : {}),
      ...(wire.aud != null ? { aud: wire.aud } : {}),
      ...(wire.permissions != null
        ? {
            permissions: wire.permissions.map((p) => ({
              resourceId: p.resource_id,
              resourceScopes: p.resource_scopes,
              exp: p.exp,
            })),
          }
        : {}),
    };
  }

  // -------------------------------------------------------------------------
  // 7. revoke
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/revoke` (RFC 7009, §12.1) — revoke an access or refresh
   * token. Returns nothing.
   *
   * Per RFC 7009 the server answers `200` for unknown, expired and
   * already-revoked tokens alike, so revocation is **idempotent**: any `200`
   * is success and no error is raised for a token the server has never seen.
   * Only a `401` (client authentication failed) is an error, surfaced as
   * `OAuthProtocolError` (§12.1 note 5, §12.3 rule 3).
   *
   * A public client (no `clientSecret`) sends its `client_id` alone (RFC 7009 §2.1).
   */
  async revoke(params: RevokeParams): Promise<void> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('token', exposeSecret(params.token));
    form.set('client_id', this.#options.clientId);
    if (this.#options.clientSecret !== undefined) {
      form.set('client_secret', this.#requireClientSecret('revoke'));
    }
    if (params.tokenTypeHint !== undefined) {
      form.set('token_type_hint', params.tokenTypeHint);
    }

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'revocation_endpoint'), params.tenantId);
    await this.#postForm<void>(url, form, 'revoke request failed');
  }

  // -------------------------------------------------------------------------
  // 8. ssoStart
  // -------------------------------------------------------------------------

  /**
   * Resolves the tenant and org forms (arguments first, then the session's
   * construction options, §5.1) and builds the request body shared by
   * {@link ssoStart} and {@link ssoStartOauth2}.
   *
   * @throws AuthError client-side, without a wire call, when tenant or org
   *   context cannot be resolved.
   */
  #ssoStartBody(
    operation: 'ssoStart' | 'ssoStartOauth2',
    params: SsoStartParams | SsoStartOauth2Params,
  ): Record<string, string> {
    const tenantId = params.tenantId ?? this.#session.tenantId;
    const tenantSlug = params.tenantSlug ?? this.#session.tenantSlug;
    const orgId = params.orgId ?? this.#session.orgId;
    const orgSlug = params.orgSlug ?? this.#session.orgSlug;

    if (!tenantId && !tenantSlug) {
      throw new AuthError(
        `${operation} requires tenant context: pass tenantId or tenantSlug, or construct the client with one (CONTRACT.md §5.1).`,
      );
    }
    if (!orgId && !orgSlug) {
      throw new AuthError(
        `${operation} requires organization context: pass orgId or orgSlug, or construct the client with one (CONTRACT.md §5.1).`,
      );
    }

    const body: Record<string, string> = {
      federation_config_id: params.federationConfigId,
      redirect_uri: params.redirectUri,
    };
    // One tenant form AND one org form (§5.1). The UUID form wins when both
    // are present, mirroring how tenantSlug/tenantId already resolve.
    if (tenantId) {
      body.tenant_id = tenantId;
    } else if (tenantSlug) {
      body.tenant_slug = tenantSlug;
    }
    if (orgId) {
      body.org_id = orgId;
    } else if (orgSlug) {
      body.org_slug = orgSlug;
    }
    return body;
  }

  /**
   * `POST /api/v1/auth/federation/oidc/start` (§12.1) — step 1 of first-time
   * SSO against an **upstream** IdP. No JWT required.
   *
   * One tenant form (`tenantId` or `tenantSlug`) and one org form (`orgId` or
   * `orgSlug`) must be resolvable, from the arguments or from the session's
   * construction options (§5.1). Redirect the browser to the returned
   * `authorizeUrl` and round-trip `state` back into {@link ssoComplete}
   * unmodified — the server keeps the nonce to itself (§12.1 note 7).
   *
   * @throws AuthError client-side, without a wire call, when tenant or org
   *   context cannot be resolved.
   */
  async ssoStart(params: SsoStartParams): Promise<SsoStartResult> {
    const body = this.#ssoStartBody('ssoStart', params);

    const response = await this.#postJson<OidcStartResponseWire>(
      SSO_START_PATH,
      body,
      'ssoStart request failed',
    );
    return {
      authorizeUrl: response.data.authorize_url,
      state: response.data.state,
      expiresInSecs: response.data.expires_in_secs,
    };
  }

  // -------------------------------------------------------------------------
  // 9. ssoComplete
  // -------------------------------------------------------------------------

  /**
   * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — step 2 of upstream
   * SSO: consumes the single-use `state`, provisions or links the user, and
   * establishes the session.
   *
   * @remarks
   * The session arrives as **`Set-Cookie`**, not in the response body
   * (§12.1 note 6), so this call must go through the §4 cookie jar: use a
   * `NodeSession` (`createNodeSession`/`createNodeClient`) or the session is
   * silently lost. On success the session is marked authenticated and its
   * post-authentication hook runs, syncing the CSRF token and cached access
   * token out of the jar exactly as `login()` does.
   *
   * §12.4 does not apply here — no ID token ever reaches the SDK on the
   * federation path.
   */
  async ssoComplete(params: SsoCompleteParams): Promise<SsoCompleteResult> {
    return this.#session.changeCredentials(async (signIn) => {
      const response = await this.#postJson<SsoLoginSuccessResponseWire>(
        SSO_CALLBACK_PATH,
        { state: params.state, code: params.code, ...callbackMembers(params) },
        'ssoComplete request failed',
        this.#session.signInConfig(signIn, 'session_id'),
      );
      this.#session.requireLive(signIn);

      this.#session.authenticated = true;
      this.#session.adoptIdentity();
      this.#forgetPreviousPrincipal();
      // Same post-login sync login()/verifyMfa() perform (CR-01/D-05): reads the
      // freshly-set axiam_csrf/axiam_access cookies out of the jar. A no-op on
      // the browser SharedSession, which has no jar.
      await this.#session.onAuthenticated?.();

      return {
        userId: response.data.user_id,
        sessionId: response.data.session_id,
        expiresIn: response.data.expires_in,
        redirectUri: response.data.redirect_uri,
      };
    });
  }

  // -------------------------------------------------------------------------
  // 10. ssoProviders  (contract 1.38)
  // -------------------------------------------------------------------------

  /**
   * `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X"
   * buttons to render for a workspace.
   *
   * @remarks
   * The identifiers travel as **query** parameters; this is a `GET` and sends
   * no body. The neighbouring start operations take the same four in a JSON
   * body, and the two are one copy-paste apart, which is why there is a test
   * asserting the location.
   *
   * **An empty list is a success.** An unknown organization, a known one with
   * nothing configured, and a request naming no workspace at all all answer
   * `200` with an empty `providers` array (§12.1 note 9). This method returns
   * every one of them as an ordinary result and synthesises no not-found: the
   * endpoint is deliberately shaped so it cannot be used to enumerate
   * organization or tenant slugs, and an SDK that reintroduced the
   * distinction would reintroduce the oracle. A caller learns it named the
   * workspace wrongly at the start operations, where every failure is a
   * uniform `401`.
   *
   * For the same reason this does **not** refuse client-side when no
   * organization resolves, unlike {@link ssoStart} and
   * {@link ssoStartOauth2}, which do.
   */
  async ssoProviders(params: SsoProvidersParams = {}): Promise<FederationProviderList> {
    this.#session.ensureOpen();
    const tenantId = params.tenantId ?? this.#session.tenantId;
    const tenantSlug = params.tenantSlug ?? this.#session.tenantSlug;
    const orgId = params.orgId ?? this.#session.orgId;
    const orgSlug = params.orgSlug ?? this.#session.orgSlug;

    const query = new URLSearchParams();
    if (orgId) {
      query.set('org_id', orgId);
    } else if (orgSlug) {
      query.set('org_slug', orgSlug);
    }
    if (tenantId) {
      query.set('tenant_id', tenantId);
    } else if (tenantSlug) {
      query.set('tenant_slug', tenantSlug);
    }

    const search = query.toString();
    const url = search ? `${SSO_PROVIDERS_PATH}?${search}` : SSO_PROVIDERS_PATH;
    let response: AxiosResponse<PublicFederationProvidersResponseWire>;
    try {
      response = await this.#session.axios.get<PublicFederationProvidersResponseWire>(url);
    } catch (err) {
      throw mapOidcError(err, url, 'ssoProviders request failed');
    }

    return {
      providers: (response.data.providers ?? []).map(
        (wire): FederationProvider => ({
          id: wire.id,
          providerKind: wire.provider_kind,
          displayName: wire.display_name,
          protocol: wire.protocol,
          hasBundledMark: wire.has_bundled_mark,
          inherited: wire.inherited,
          ...(wire.button_icon ? { buttonIcon: wire.button_icon } : {}),
        }),
      ),
    };
  }

  // -------------------------------------------------------------------------
  // 11. ssoStartOauth2  (contract 1.38)
  // -------------------------------------------------------------------------

  /**
   * `POST /api/v1/auth/federation/oauth2/start` (§12.1) — step 1 of a login
   * through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`).
   *
   * @remarks
   * Call this, rather than {@link ssoStart}, exactly when the provider's
   * `protocol` is `OAuth2` (§12.1 note 10). The server refuses a mismatch
   * with `400` rather than accepting it silently, so a client that assumes
   * OIDC fails on every GitHub button.
   *
   * PKCE is mandatory on this path — it is the only replay protection left
   * once there is no `nonce` — and is generated and stored **server-side**.
   * Nothing about it appears in this request or its response (§12.1 note 11),
   * and this method computes no verifier.
   *
   * @throws AuthError client-side, without a wire call, when tenant or org
   *   context cannot be resolved. On the wire, a **`400`** can mean the
   *   `redirectUri` is not on an origin the deployment accepts (§12.1 rule
   *   12a) and surfaces as `NetworkError` — §2's `400` row, this taxonomy's
   *   configuration/programming-error member, as distinct from the
   *   `AuthError` a `401` gets. It is not retried; the same origin will be
   *   refused again.
   */
  async ssoStartOauth2(params: SsoStartOauth2Params): Promise<SsoStartResult> {
    const body = this.#ssoStartBody('ssoStartOauth2', params);

    const response = await this.#postJson<OAuth2StartResponseWire>(
      SSO_OAUTH2_START_PATH,
      body,
      'ssoStartOauth2 request failed',
    );
    return {
      authorizeUrl: response.data.authorize_url,
      state: response.data.state,
      expiresInSecs: response.data.expires_in_secs,
    };
  }

  // -------------------------------------------------------------------------
  // 12. ssoCompleteOauth2  (contract 1.38)
  // -------------------------------------------------------------------------

  /**
   * `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — step 2 of a
   * plain-OAuth2 login.
   *
   * @remarks
   * The session arrives as **`Set-Cookie`** (§12.1 note 6), so this call must
   * go through the §4 cookie jar exactly as {@link ssoComplete} must.
   *
   * §12.4 does not apply: an `OAuth2` provider issues no ID token, so there
   * is nothing to validate. The server authenticated the user by calling a
   * configured userinfo endpoint with the access token it had just received —
   * configuration and transport trust rather than cryptographic trust (§12.1
   * note 11).
   */
  async ssoCompleteOauth2(params: SsoCompleteOauth2Params): Promise<SsoCompleteResult> {
    return this.#completeFederationSession(
      SSO_OAUTH2_CALLBACK_PATH,
      { state: params.state, code: params.code, ...callbackMembers(params) },
      'ssoCompleteOauth2 request failed',
    );
  }

  // -------------------------------------------------------------------------
  // 13. ssoCompleteHandoff  (contract 1.38)
  // -------------------------------------------------------------------------

  /**
   * `POST /api/v1/auth/federation/handoff` (§12.1) — redeem the single-use
   * code the SAML and Apple flows deliver.
   *
   * @remarks
   * Those two protocols return **cross-site**, so the server cannot set
   * `SameSite=Strict` session cookies on that response. It instead redirects
   * the browser to the SPA's callback URL with an `axiam_handoff` query
   * parameter ({@link HANDOFF_QUERY_PARAM}); this call posts that code back
   * same-origin, and *this* response is the one carrying the cookies (§12.1
   * note 12).
   *
   * **The code is gone either way.** It is valid for
   * {@link HANDOFF_CODE_TTL_SECS} seconds and redeemable **once**. Redeem it
   * from the same origin, immediately, and never retry a failed redemption: a
   * `401` is terminal, and this method makes exactly one wire call so that it
   * cannot become a retry by accident. Unknown, expired and already-redeemed
   * all answer the same `401`, deliberately — telling them apart is not
   * something a caller gets to do.
   */
  async ssoCompleteHandoff(params: SsoCompleteHandoffParams): Promise<SsoCompleteResult> {
    return this.#completeFederationSession(
      SSO_HANDOFF_PATH,
      { code: params.code },
      'ssoCompleteHandoff request failed',
    );
  }

  // -------------------------------------------------------------------------
  // §14 Device Authorization Grant (RFC 8628)
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/device_authorization` (CONTRACT.md §14.1) — start the grant
   * and obtain the code pair.
   *
   * @remarks
   * **The client authenticates as it does at every other token request
   * (contract 1.62, §14.1 rule 2).** A client built with a `clientSecret` sends
   * it as `client_secret` in the **form body** — never as `Authorization:
   * Basic`, whatever the client is registered for (§12.1 rule 3 stands for
   * this route, and the maintainer's 2026-10-16 "same rules" reading fixes the
   * form body) — and a client with a §6.1 client certificate presents it on the
   * connection, through the `mtls_endpoint_aliases` entry when discovery
   * publishes one (§21.3). **A public client sends no credential at all** and
   * is never refused client-side, so a device that cannot hold a secret still
   * works. The SDK sends a credential only when its caller configured one: it
   * never borrows one from another configuration. `private_key_jwt` client
   * authentication is not implemented by this SDK.
   *
   * A `401` with `{"error":"invalid_client"}` is an {@link OAuthProtocolError}
   * (§14.2 rule 5), is made once, and does not enter the §9 refresh guard.
   */
  async deviceAuthorize(params: DeviceAuthorizeParams = {}): Promise<DeviceAuthorization> {
    const configuration = await this.#configuration(params.configuration);
    const endpoint = this.#optionalEndpoint(configuration, 'device_authorization_endpoint');
    if (!endpoint) {
      throw new AuthError(
        "the authorization server's discovery document advertises no " +
          'device_authorization_endpoint: this server does not support the device grant ' +
          '(CONTRACT.md §14.1)',
      );
    }

    const form = new URLSearchParams();
    form.set('client_id', this.#options.clientId);
    // §14.1 rule 2: a configured secret rides in the form body; a public
    // client's form carries none.
    this.#appendClientSecret(form);
    if (params.scope !== undefined) {
      form.set('scope', Array.isArray(params.scope) ? params.scope.join(' ') : params.scope);
    }

    const url = this.#endpointUrl(endpoint, params.tenantId);
    const { data } = await this.#postForm<DeviceAuthorizationResponseWire>(
      url,
      form,
      'device authorization request failed',
    );

    return {
      deviceCode: new Sensitive(data.device_code),
      userCode: data.user_code,
      verificationUri: data.verification_uri,
      ...(data.verification_uri_complete != null
        ? { verificationUriComplete: data.verification_uri_complete }
        : {}),
      expiresIn: data.expires_in,
      // §14.2 rule 2: the interval comes from the response; only its absence
      // falls back to the RFC default. A server-sent 0 is treated as absent —
      // polling with no delay is never what the server meant.
      interval: data.interval != null && data.interval > 0 ? data.interval : DEFAULT_POLL_INTERVAL_SECS,
    };
  }

  // -------------------------------------------------------------------------
  // §26 Pushed Authorization Requests (RFC 9126)
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/par` (CONTRACT.md §26.1) — push the authorization request
   * over the back channel and get an opaque handle to redirect with.
   *
   * @remarks
   * PAR moves the authorization request off the browser. Instead of putting
   * `scope`, `redirect_uri`, `state` and the PKCE challenge into a URL the user
   * agent carries, the client POSTs them straight to AXIAM over an
   * authenticated channel and puts an opaque `request_uri` in the redirect.
   * What travels through the browser is then a random string that cannot be
   * edited into meaning something else.
   *
   * **Required for a FAPI 2.0 client** — `profile: "fapi2"` refuses a
   * registration that does not set `require_par`, so such a client cannot
   * authorize any other way (§21.1).
   *
   * This is a §12 extension, not a replacement: `oidcExchange` afterwards is
   * unchanged, and carries the same `codeVerifier` and `redirectUri`
   * ({@link PushedAuthorizationRequest.codeVerifier} is the one `oidcBegin`
   * produced — §26.2 rule 6).
   *
   * @example
   * ```ts
   * const configuration = await oidc.oidcDiscover();
   * const begun = oidc.oidcBegin({ configuration, redirectUri, scope: 'openid profile' });
   * const pushed = await oidc.oidcPar({ request: begun, redirectUri, scope: 'openid profile' });
   *
   * redirect(pushed.authorizationUrl);           // client_id + request_uri, nothing else
   * // …later, on the callback:
   * const tokens = await oidc.oidcExchange({
   *   code, redirectUri, nonce: pushed.nonce, codeVerifier: pushed.codeVerifier,
   * });
   * ```
   */
  async oidcPar(params: OidcParParams): Promise<PushedAuthorizationRequest> {
    if (params.idpHint !== undefined) checkIdpHint('oidcPar', params.idpHint);
    const configuration = await this.#configuration(params.configuration);
    const endpoint = this.#optionalEndpoint(configuration, 'pushed_authorization_request_endpoint');
    if (!endpoint) {
      throw new AuthError(
        "the authorization server's discovery document advertises no " +
          'pushed_authorization_request_endpoint: this server does not support RFC 9126 ' +
          '(CONTRACT.md §26.1)',
      );
    }

    // §26.2 rule 1: everything below was computed by `oidcBegin`. There is no
    // second generator here, and there must not be — two sources for `state`
    // or the PKCE pair are two things that can disagree.
    const request = params.request;
    const form = new URLSearchParams();
    form.set('client_id', this.#options.clientId);
    form.set('response_type', 'code');
    form.set('redirect_uri', params.redirectUri);
    form.set('scope', normalizeScope(params.scope));
    form.set('state', request.state);
    form.set('nonce', request.nonce);
    form.set('code_challenge', computeCodeChallenge(exposeSecret(request.codeVerifier)));
    form.set('code_challenge_method', CODE_CHALLENGE_METHOD_S256);
    // RFC 9449 §10.1 — bind the authorization code to the client's DPoP key at
    // authorization time rather than only at the token request, so a stolen
    // code cannot be redeemed with a different key. Caller-supplied: this SDK
    // verifies proofs (§21.7.2) but generates none, so it holds no key whose
    // thumbprint it could compute. Emitted only when set — §12.1 forbids
    // sending an empty value for an absent optional field.
    if (params.dpopJkt !== undefined) {
      form.set('dpop_jkt', params.dpopJkt);
    }
    // §26.2 rule 8 (contract 1.65): the provider hint rides the pushed body, once,
    // and only when set. It is never added to the redirect URL built below.
    // D-N36 (C165-11): when the argument is unset, the hint the begin URL carries is pushed;
    // the argument wins when both are set. Never twice, never a second source.
    const pushedHint = params.idpHint ?? beginUrlIdpHint(request.url);
    if (pushedHint !== undefined) {
      checkIdpHint('oidcPar', pushedHint);
      form.set(IDP_HINT_PARAM, pushedHint);
    }
    // NOT pushed, and never to be added: `request_uri`. RFC 9126 §2.1 makes it
    // the one authorization parameter a client MUST NOT push, and openapi.json
    // models it on the request schema only so the server can refuse it. A
    // client able to send it is a client able to chain one pushed request into
    // another, which is the attack the refusal exists to stop.
    this.#appendClientSecret(form);

    const url = this.#endpointUrl(endpoint, params.tenantId);
    // Deliberately NOT routed through the §16 retry helper: this is a POST that
    // creates server state, so it falls outside §16.2's read-only eligibility
    // exactly as `oidcExchange` does. The safe recovery from a transport
    // failure is a fresh push, which costs one round trip and cannot
    // double-consume anything (§26.2 rule 4).
    const { data } = await this.#postForm<PushedAuthorizationResponseWire>(
      url,
      form,
      'pushed authorization request failed',
    );

    // §26.2 rule 2: exactly two query parameters. Not `response_type`, not
    // `redirect_uri`, not `scope`, not `state`, not the PKCE pair — the server
    // REFUSES a request carrying both a `request_uri` and any inline
    // authorization parameter rather than merging them, because merging is
    // where parameter confusion lives: an attacker supplies the inline value
    // they want and lets the pushed copy satisfy whichever check reads the
    // other one. Re-adding them "for compatibility" restores the attack.
    const target = assertSecureUrl('authorization_endpoint', configuration.authorization_endpoint);
    const query = new URLSearchParams();
    query.set('client_id', this.#options.clientId);
    query.set('request_uri', data.request_uri);
    target.search = query.toString().replace(/\+/g, '%20');

    return {
      authorizationUrl: target.toString(),
      requestUri: new Sensitive(data.request_uri),
      expiresIn: data.expires_in,
      state: request.state,
      nonce: request.nonce,
      codeVerifier: request.codeVerifier,
    };
  }

  /**
   * `POST /oauth2/token` with the device-code grant (CONTRACT.md §14.1) —
   * **one** poll attempt.
   *
   * @remarks
   * The raw single call, so an application driving its own loop (a UI
   * rendering a countdown, say) can. The five RFC 8628 §3.5 answers surface as
   * {@link OAuthProtocolError} — `authorization_pending` and `slow_down`
   * included — so a hand-rolled loop dispatches on the same answers
   * {@link deviceLogin} does. Most callers want {@link deviceLogin}.
   *
   * Client authentication is the one {@link deviceAuthorize} describes
   * (contract 1.62, §14.1 rule 2): a configured `clientSecret` is sent as
   * `client_secret` in the form body, never as `Authorization: Basic`; a public
   * client sends none; `client_id` is sent on **every** poll (§14.1 rule 3). A
   * `401 invalid_client` surfaces as {@link OAuthProtocolError}, is not retried
   * and does not enter the §9 refresh guard (§14.2 rule 5). Any `429`
   * is an {@link OAuthProtocolError} with `error == 'rate_limit_exceeded'` too
   * (rule 9, whatever its body names) — never `slow_down`; {@link deviceLogin}
   * waits it out. Its `Retry-After` is not exposed, so a hand-rolled loop
   * should wait at least one interval on it without raising the interval, or
   * use {@link deviceLogin}. This SDK ships no
   * DPoP proof generator, so it cannot drive a client registered for DPoP; it
   * surfaces that client's refusal as the same `invalid_client`.
   */
  async devicePoll(params: DevicePollParams): Promise<OidcTokenSet> {
    return this.#devicePoll(params, undefined);
  }

  /** {@link devicePoll}; `bound` is the loop's deadline, which a §16 retry inside the poll must not pass. */
  async #devicePoll(params: DevicePollParams, bound: PollDeadline | undefined): Promise<OidcTokenSet> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', DEVICE_CODE_GRANT_TYPE);
    form.set('device_code', exposeSecret(params.deviceCode));
    form.set('client_id', this.#options.clientId);
    // §14.1 rule 2, as at deviceAuthorize and every other token request.
    this.#appendClientSecret(form);

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), params.tenantId);
    const wire = await this.#postDevicePoll(url, form, bound);
    // No nonce: the device grant has no authorization request to carry one,
    // and §12.4 rule 6 applies to the authorization-code flow.
    return this.#toTokenSet(wire, configuration, undefined);
  }

  /**
   * The composed §14.3 helper: start the grant, hand the caller the user code,
   * poll to completion.
   *
   * @remarks
   * `onUserCode` is awaited **before the first poll** — §14.3 rule 2 requires
   * the caller to have had the chance to display the code before polling
   * begins. The SDK never prints it.
   *
   * Per §14.3 rule 4 (contract 1.7 errata) this SDK **returns** the token set;
   * whether it is adopted is the same MAY as `loginClientCredentials`.
   *
   * Polling follows §14.2: the interval comes from the response; `slow_down`
   * adds 5 s **permanently**; `authorization_pending` loops; `access_denied`
   * and `expired_token` raise distinct errors; polling stops at `expires_in`
   * even if the server has not yet said `expired_token`. A 5xx or transport
   * failure mid-poll is **not** terminal (rule 6) — the loop absorbs it and
   * tries again, bounded by the same deadline, because a server restart must
   * not lose a grant the user has already approved: that bound holds for the
   * §16 retry inside a poll too, whose waits are served on the loop's clock and
   * never reach the deadline (`Retry-After` included; the typed `expired_token`
   * is raised at once, C164-36). A `429
   * rate_limit_exceeded` (rule 9, contract 1.64) is not terminal either: the
   * loop waits `Retry-After` as a minimum (capped at the `expires_in`
   * deadline), counts the wait as one interval, does **not** raise the
   * interval, and polls again.
   */
  async deviceLogin(params: DeviceLoginParams): Promise<OidcTokenSet> {
    const clock = this.#sessionClock(params.clock ?? SYSTEM_CIBA_CLOCK);
    const configuration = await this.#configuration(params.configuration);
    clock.check();
    const authorization = await this.deviceAuthorize({
      ...(params.scope !== undefined ? { scope: params.scope } : {}),
      ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
      configuration,
    });
    // §14.2 rule 4 (C164-05): the deadline is a point on the clock, taken when the
    // authorization arrives, so the time `onUserCode` and every poll take count
    // against it and not only the sleeps do.
    const deadline = clock.now() + authorization.expiresIn * 1000;

    // §14.3 rule 2 — before any polling.
    await params.onUserCode(authorization);

    const schedule = new PollSchedule(authorization.interval, authorization.expiresIn);

    for (;;) {
      // Read before `tick()`, which serves a pending `Retry-After`.
      const waitSecs = schedule.waitSecs;
      // §14.2 rule 4: the deadline is authoritative. Checking before sleeping
      // keeps the SDK from issuing a request that can only be refused, and
      // reports it under the same `expired_token` code the server would have
      // used — so a caller's branch does not care which side noticed first.
      if (!schedule.tick() || clock.now() + waitSecs * 1000 >= deadline) {
        throw new OAuthProtocolError(
          'expired_token',
          'the device authorization expired before the user completed it ' +
            '(client-side deadline from expires_in; CONTRACT.md §14.2 rule 4)',
        );
      }

      await clock.sleep(waitSecs * 1000);

      try {
        const tokens = await this.#devicePoll(
          {
            deviceCode: authorization.deviceCode,
            ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
            configuration,
          },
          { deadline, clock },
        );
        clock.check();
        return tokens;
      } catch (err) {
        if (err instanceof OAuthProtocolError) {
          if (err.error === 'authorization_pending') {
            continue;
          }
          if (err.error === 'slow_down') {
            // Only the `400` gets here: a `429` is `rate_limit_exceeded` below,
            // whatever its body names (§14.2 rule 9, amended).
            schedule.slowDown(); // §14.2 rule 1: cumulative, never reset.
            continue;
          }
          if (err.error === 'rate_limit_exceeded') {
            // §14.2 rule 9 (contract 1.64): wait `Retry-After` as a minimum,
            // count it as one interval, leave the interval alone, poll again.
            const pollWaitMs = POLL_RETRY_AFTER_MS.get(err);
            schedule.rateLimited(pollWaitMs === undefined ? undefined : pollWaitMs / 1000);
            continue;
          }
          throw err; // expired_token / access_denied / invalid_grant
        }
        // §14.2 rule 6: transport and 5xx failures are not among the five
        // protocol answers and are not terminal — a 5xx whatever its body
        // (contract 1.64, amended): `500 {"error":"server_error"}` maps to
        // `NetworkError` by status, before the body is read.
        if (err instanceof NetworkError) {
          continue;
        }
        throw err;
      }
    }
  }

  // -------------------------------------------------------------------------
  // §15 Token Exchange (RFC 8693)
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/token` with the RFC 8693 grant (CONTRACT.md §15.1) —
   * exchange a token for a **narrower** one.
   *
   * @remarks
   * The exchanging client authenticates (`client_secret_post`): unlike §14's
   * device, this is a confidential service.
   *
   * What this method deliberately does **not** do:
   *
   * - **No default `actorToken`** (§15.2 rule 1). Passing none asks for
   *   *impersonation*; the SDK will not quietly reuse the client's own session
   *   token as the actor and turn that into a delegation.
   * - **No substitute for an actor token that was refused** (§15.2 rule 9). The
   *   actor token must have been issued to this client — the usual one is its
   *   own `client_credentials` token, `loginClientCredentials()`, which the
   *   caller obtains and passes. Any other is answered `400 invalid_request`
   *   (`actor_token was not issued to the exchanging client`), surfaced
   *   unchanged: not retried, not dropped, not replaced.
   * - **No retry or downgrade on `unauthorized_client`** (rule 2) — a
   *   registration fact an operator must fix.
   * - **No auto-narrowing on `invalid_scope`** (rule 3). The server refuses
   *   instead of silently narrowing precisely so the caller finds out here.
   * - **No adoption** (rule 5). The returned token is handed onward in one
   *   outbound call; adopting it would silently re-privilege every subsequent
   *   call this client makes.
   *
   * A cross-tenant subject token answers `invalid_grant`, identically to an
   * expired one. The SDK does not try to tell them apart (§15.3): the server
   * collapses them because distinguishing them is a tenant-enumeration signal.
   *
   * @throws AuthError when no `clientSecret` is configured — client-side, with
   * no wire call.
   */
  async tokenExchange(params: TokenExchangeParams): Promise<ExchangedToken> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', TOKEN_EXCHANGE_GRANT_TYPE);
    form.set('subject_token', exposeSecret(params.subjectToken));
    // Whatever the caller named, verbatim. The subject token is NEVER decoded
    // to pick this (§15.7): which kind of token the caller holds is the
    // caller's to know, and a guess here is the difference between a request
    // that is refused and one that is silently reinterpreted.
    form.set('subject_token_type', params.subjectTokenType);
    if (params.actorToken !== undefined) {
      form.set('actor_token', exposeSecret(params.actorToken));
      // Sent exactly when `actor_token` is: RFC 8693 §2.1 requires the pair,
      // and the type alone is a malformed request.
      form.set('actor_token_type', ACCESS_TOKEN_TYPE);
    }
    if (params.scopes !== undefined) {
      form.set('scope', params.scopes.join(' '));
    }
    if (params.audience !== undefined) {
      form.set('audience', params.audience);
    }
    if (params.resource !== undefined) {
      form.set('resource', params.resource);
    }
    if (params.clientIp !== undefined) {
      form.set('axiam_client_ip', params.clientIp);
    }
    form.set('client_id', this.#options.clientId);
    form.set('client_secret', this.#requireClientSecret('tokenExchange'));

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), params.tenantId);
    const { data } = await this.#postForm<TokenExchangeResponseWire>(
      url,
      form,
      'token exchange request failed',
    );

    return {
      accessToken: new Sensitive(data.access_token),
      issuedTokenType: data.issued_token_type,
      tokenType: data.token_type,
      expiresIn: data.expires_in,
      ...(data.scope != null ? { scope: data.scope } : {}),
    };
  }

  // -------------------------------------------------------------------------
  // §20 UMA 2.0 — Protection API and ticket grant
  // -------------------------------------------------------------------------

  /**
   * `POST /uma2/rreg/resource_set` — register a resource set (CONTRACT.md §20.1).
   *
   * @remarks
   * The `pat` is an explicit parameter, not this client's session. A Protection
   * API Token must be a **client-credentials** token, because a ticket binds to
   * the `client_id` that minted it — and this client's session is usually a
   * *user* session, which names no client to bind to (§20.2 rule 1).
   */
  async umaRegisterResource(
    pat: Sensitive<string> | string,
    resource: ResourceSet,
  ): Promise<ResourceSet> {
    const wire = await this.#umaProtection<ResourceSetWire>(
      'post',
      '/uma2/rreg/resource_set',
      pat,
      toResourceSetWire(resource),
    );
    return fromResourceSetWire(wire);
  }

  /** `GET /uma2/rreg/resource_set/{id}` — read a resource set (§20.1). */
  async umaReadResource(pat: Sensitive<string> | string, id: string): Promise<ResourceSet> {
    const wire = await this.#umaProtection<ResourceSetWire>(
      'get',
      `/uma2/rreg/resource_set/${uuidSegment(id, 'id', 'umaReadResource')}`,
      pat,
    );
    return fromResourceSetWire(wire);
  }

  /**
   * `PUT /uma2/rreg/resource_set/{id}` — replace a resource set (§20.1).
   *
   * @remarks
   * **The scope list is replaced, not merged** (§20.2 rule 8). Whatever
   * `resource.resourceScopes` holds becomes the complete declared set; omitting
   * a scope removes it, which is how a resource server drops an authority. This
   * method performs no read-before-write.
   */
  async umaUpdateResource(
    pat: Sensitive<string> | string,
    id: string,
    resource: ResourceSet,
  ): Promise<ResourceSet> {
    const wire = await this.#umaProtection<ResourceSetWire>(
      'put',
      `/uma2/rreg/resource_set/${uuidSegment(id, 'id', 'umaUpdateResource')}`,
      pat,
      toResourceSetWire(resource),
    );
    return fromResourceSetWire(wire);
  }

  /** `DELETE /uma2/rreg/resource_set/{id}` — deregister (§20.1). */
  async umaDeleteResource(pat: Sensitive<string> | string, id: string): Promise<void> {
    await this.#umaProtection<void>(
      'delete',
      `/uma2/rreg/resource_set/${uuidSegment(id, 'id', 'umaDeleteResource')}`,
      pat,
    );
  }

  /**
   * `GET /uma2/rreg/resource_set` — list the ids **this client** registered
   * (§20.1).
   *
   * @remarks
   * Not the tenant's whole resource tree: a protection scope does not entitle a
   * caller to enumerate it.
   */
  async umaListResources(pat: Sensitive<string> | string): Promise<string[]> {
    return this.#umaProtection<string[]>('get', '/uma2/rreg/resource_set', pat);
  }

  /**
   * `POST /uma2/perm` — mint a permission ticket (§20.1).
   *
   * @remarks
   * Scope names are validated **here**, against each resource's declared set.
   * Asking for an undeclared scope is a `400`, not a denial — the two are
   * different failures, and this SDK surfaces the distinction the server draws
   * rather than flattening it.
   */
  async umaRequestTicket(
    pat: Sensitive<string> | string,
    permissions: RequestedPermission[],
  ): Promise<Sensitive<string>> {
    const wire = await this.#umaProtection<{ ticket: string }>(
      'post',
      '/uma2/perm',
      pat,
      permissions.map((p) => ({
        resource_id: p.resourceId,
        resource_scopes: p.resourceScopes,
      })),
    );
    return new Sensitive(wire.ticket);
  }

  /**
   * `POST /oauth2/token` with the uma-ticket grant (§20.1) — exchange a ticket
   * for an RPT.
   *
   * @remarks
   * **This method never retries.** It issues exactly one request and is outside
   * the §16 retry policy — not on `5xx`, not on timeout, not on any transport
   * failure (§20.2 rule 6). The ticket is consumed *before* the request is
   * evaluated, so a failed exchange has already spent it: a retry cannot
   * succeed, and under concurrency it is precisely the concurrent redemption a
   * server whose storage engine this SDK cannot attest may admit twice
   * (ilpanich/axiam#302). On failure, request a **new** ticket.
   *
   * What it deliberately does not do:
   *
   * - **No default `claimToken`** (rule 2) — it is required. Defaulting it to
   *   the resource server's own PAT would mint an RPT for the resource server
   *   instead of for the user.
   * - **No auto-narrowing on `access_denied`** (rule 3). A partial grant is
   *   refused whole; whether two-of-three permissions is useful is the
   *   application's judgement, not this SDK's.
   * - **No adoption** (rule 4). The RPT is the *requesting party's* token.
   *   Adopting it would re-privilege every later call this client makes as that
   *   user.
   *
   * The four ticket refusals — unknown, expired, already used, wrong client —
   * all answer `invalid_grant` with one message. This SDK does not try to tell
   * them apart (§20.4): the server collapses them so a caller cannot probe for
   * live ticket handles.
   *
   * @throws AuthError when no `clientSecret` is configured — client-side, with
   * no wire call.
   */
  async umaExchangeTicket(params: UmaExchangeTicketParams): Promise<RequestingPartyToken> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', UMA_TICKET_GRANT_TYPE);
    form.set('ticket', exposeSecret(params.ticket));
    form.set('claim_token', exposeSecret(params.claimToken));
    form.set('claim_token_format', UMA_CLAIM_TOKEN_FORMAT);
    form.set('client_id', this.#options.clientId);
    form.set('client_secret', this.#requireClientSecret('umaExchangeTicket'));

    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), params.tenantId);
    // One POST, no retry wrapper. See the rule-6 note above — this is the §16
    // exception, and it is load-bearing rather than stylistic.
    let data: RptResponseWire;
    try {
      const config: AxiosRequestConfig = {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        maxRedirects: 0,
      };
      const response = await this.#session.axios.post<RptResponseWire>(
        url,
        form.toString(),
        config,
      );
      data = response.data;
    } catch (err) {
      throw mapUmaGrantError(err, url, 'uma ticket exchange request failed');
    }

    return {
      accessToken: new Sensitive(data.access_token),
      tokenType: data.token_type,
      expiresIn: data.expires_in,
    };
  }

  /** Shared PAT-authenticated Protection API request. */
  async #umaProtection<T>(
    method: 'get' | 'post' | 'put' | 'delete',
    path: string,
    pat: Sensitive<string> | string,
    body?: unknown,
  ): Promise<T> {
    this.#session.ensureOpen();
    // §20.2 rule 1: the PAT is the only credential on the request. No session cookie, CSRF token
    // or bearer of the session is added, and a `401` starts no refresh.
    const config = {
      ...this.#session.noCredentialsConfig(),
      headers: { Authorization: `Bearer ${exposeSecret(pat)}` },
      axiamDetached: true,
      [NO_REFRESH_REPLAY]: true,
    } as AxiosRequestConfig;
    try {
      const response =
        method === 'get' || method === 'delete'
          ? await this.#session.axios[method]<T>(path, config)
          : await this.#session.axios[method]<T>(path, body, config);
      return response.data;
    } catch (err) {
      throw mapOidcError(err, path, 'UMA protection API request failed');
    }
  }

  // -------------------------------------------------------------------------
  // §12.7 Logout helpers
  // -------------------------------------------------------------------------

  /**
   * Build the RP-initiated logout URL to redirect the user agent to
   * (CONTRACT.md §12.7.2).
   *
   * @remarks
   * Performs **no network I/O** beyond the discovery fetch the SDK caches
   * anyway, and does **not** clear this client's own session: whether the
   * local session ends is the application's decision — a backend holding a
   * service-account session must not lose it because a *user* logged out.
   *
   * `end_session_endpoint` is read from discovery and never synthesised from
   * the issuer (rule 1). Code that concatenates works against AXIAM and breaks
   * against every other OP the same application is pointed at.
   *
   * `postLogoutRedirectUri` is passed through **unvalidated against any local
   * list** (rule 3): the allow-list lives in the client's server-side
   * registration, and a client-side copy would drift and reject a URI an
   * operator had just registered.
   */
  async logoutUrl(params: LogoutUrlParams): Promise<string> {
    const configuration = await this.#configuration(params.configuration);
    const endpoint = configuration.end_session_endpoint;
    if (!endpoint) {
      throw new AuthError(
        "the authorization server's discovery document advertises no " +
          'end_session_endpoint: this server does not support RP-initiated logout ' +
          '(CONTRACT.md §12.7.2 rule 1)',
      );
    }

    const url = assertSecureUrl('end_session_endpoint', endpoint);
    url.searchParams.set('id_token_hint', exposeSecret(params.idToken));
    if (params.postLogoutRedirectUri !== undefined) {
      url.searchParams.set('post_logout_redirect_uri', params.postLogoutRedirectUri);
    }
    if (params.state !== undefined) {
      url.searchParams.set('state', params.state);
    }
    return url.toString();
  }

  /**
   * Verify a back-channel logout token the OP POSTed to this application's
   * `backchannel_logout_uri` (CONTRACT.md §12.7.3).
   *
   * @remarks
   * Every check exists because skipping it has a name:
   *
   * 1. **Signature**, through the same §12.4 JWKS verifier the ID-token path
   *    uses — no second key-fetching path. The key is selected **by `kid`**
   *    (contract 1.69): the server signs every logout token with the header
   *    `{"alg":"EdDSA","typ":"logout+jwt","kid":"<kid>"}`. A token with no
   *    `kid` is refused as `unknown_kid` (no single-key fallback, no trying
   *    every key), and an unknown `kid` causes at most one JWKS re-fetch per
   *    cooldown window and is then refused as `unknown_kid`. §10.1 rules 10
   *    and 11 (`typ` `at+jwt`, no `purpose`) apply to the access-token path
   *    only, not here.
   * 2. **`iss`/`aud`**: a token minted for another RP is not accepted here.
   * 3. **`events` carries the back-channel-logout key.** This is what
   *    distinguishes a logout token from an ID token; skipping it means
   *    accepting a replayed ID token as a logout instruction.
   * 4. **`nonce` is absent.** Back-Channel Logout 1.0 §2.4 forbids it, and its
   *    presence is the documented signature of an ID token being replayed.
   *    Rejected, not ignored.
   * 5. **At least one of `sid`/`sub`** — a token naming neither identifies
   *    nothing.
   * 6. **`exp` in the future, `iat` recent.**
   *
   * @returns `sid`, `sub` and `jti` — never a bare boolean, because the RP has
   * to know *which* session to end.
   */
  async verifyLogoutToken(
    token: string,
    configuration?: OidcConfiguration,
  ): Promise<VerifiedLogoutToken> {
    const config = await this.#configuration(configuration);
    const { decodeProtectedHeader } = await import('jose');

    // Same alg/kid discipline as §12.4 rules 1-2 (§12.7.3 rule 1), applied
    // before any key lookup: a token with no `kid` gets no "the only key"
    // fallback and is refused as `unknown_kid`.
    let header: { alg?: string; kid?: string };
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new AuthError('logout token is not a well-formed JWS');
    }
    if (!(ACCEPTED_TOKEN_ALGS as readonly unknown[]).includes(header.alg)) {
      throw new AuthError(`logout token alg must be EdDSA or ES384, got ${String(header.alg)}`);
    }
    if (!header.kid) {
      throw new AuthError('logout token carries no kid header (unknown_kid)', 'unknown_kid');
    }

    let claims: LogoutTokenClaims;
    try {
      claims = (await this.#verifierFor(config.jwks_uri).verifySignatureOnlyUnchecked(
        token,
      )) as unknown as LogoutTokenClaims;
    } catch (err) {
      // The JWKS cache has already refreshed at most once for this `kid` (one
      // attempt per cooldown window); an unmatched `kid` is then `unknown_kid`.
      if (typeof err === 'object' && err !== null && (err as { code?: unknown }).code === 'ERR_JWKS_NO_MATCHING_KEY') {
        throw new AuthError('no JWKS key matches the logout token kid (unknown_kid)', 'unknown_kid');
      }
      // Every other refusal of `jose` leaves as the typed failure; a time claim is `token_expired`.
      const code = String((err as { code?: unknown } | null)?.code ?? '');
      if (code === 'ERR_JWT_EXPIRED' || code === 'ERR_JWT_CLAIM_VALIDATION_FAILED') {
        throw new AuthError('logout token has a time claim that does not hold (token_expired)', 'token_expired');
      }
      // A `DOMException` is the platform refusing the key, a point off the curve for one.
      if (code.startsWith('ERR_J') || err instanceof DOMException) {
        throw new AuthError('logout token signature verification failed');
      }
      throw err;
    }

    if (claims.iss !== config.issuer) {
      throw new AuthError('logout token issuer does not match the discovery document');
    }
    if (claims.aud !== this.#options.clientId) {
      throw new AuthError('logout token audience does not match this client_id');
    }

    // Without this check the whole method is an elaborate way to accept an ID
    // token.
    const event = claims.events?.[BACKCHANNEL_LOGOUT_EVENT];
    if (event === undefined || typeof event !== 'object' || event === null || Array.isArray(event)) {
      throw new AuthError(
        'not a logout token: the events claim does not carry ' +
          'http://schemas.openid.net/event/backchannel-logout',
      );
    }

    if (claims.nonce !== undefined) {
      throw new AuthError(
        'logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 forbids: ' +
          'this is an ID token being replayed as a logout token',
      );
    }

    if (claims.sid === undefined && claims.sub === undefined) {
      throw new AuthError('logout token names neither sid nor sub, so it identifies no session');
    }
    // §12.7.3 rule 5: each one present is a non-empty string.
    if ([claims.sid, claims.sub].some((v) => v !== undefined && (typeof v !== 'string' || v === ''))) {
      throw new AuthError('logout token carries a sid or sub that is not a non-empty string');
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const skew = resolveClockSkewSec(this.#options.clockSkewSec);
    if (typeof claims.exp !== 'number' || Math.floor(claims.exp) + skew < nowSec) {
      throw new AuthError('logout token has expired', 'token_expired');
    }
    if (typeof claims.iat !== 'number' || Math.ceil(claims.iat) - skew > nowSec) {
      throw new AuthError('logout token was issued in the future', 'token_expired');
    }
    if (nowSec - claims.iat > MAX_LOGOUT_TOKEN_AGE_SECS + skew) {
      throw new AuthError('logout token is too old to be a live delivery');
    }

    if (typeof claims.jti !== 'string' || claims.jti === '') {
      throw new AuthError('logout token carries no jti, so the RP cannot dedup redeliveries');
    }

    return {
      ...(claims.sid !== undefined ? { sid: claims.sid } : {}),
      ...(claims.sub !== undefined ? { sub: claims.sub } : {}),
      jti: claims.jti,
    };
  }

  // -------------------------------------------------------------------------
  // internals
  // -------------------------------------------------------------------------

  /**
   * One `oidcRefresh` wire call: the unit the per-token single-flight map shares. It deliberately holds
   * NO session-wide lock across the call (§9 rules 5 and 7, contract clarification): flights of
   * different refresh tokens run independently and concurrently, and the §1 cookie-session refresh
   * (the session's own `refreshGuard`) neither waits for nor fails them. The per-key map in
   * {@link OidcClient.oidcRefresh} is the guard; a refresh token namespace is not the session cookie's.
   */
  async #refreshFlight(params: OidcRefreshParams & { tenantId: string }): Promise<OidcTokenSet> {
    const configuration = await this.#configuration(params.configuration);
    const form = new URLSearchParams();
    form.set('grant_type', 'refresh_token');
    form.set('refresh_token', exposeSecret(params.refreshToken));
    form.set('client_id', this.#options.clientId);
    this.#appendClientSecret(form);
    if (params.scope !== undefined) {
      form.set('scope', params.scope);
    }
    const wire = await this.#postToken(configuration, form, params.tenantId);
    // No nonce: rule 6 does not apply to a refresh-issued ID token.
    return this.#toTokenSet(wire, configuration, undefined);
  }

  // -------------------------------------------------------------------------
  // §33 CIBA — client-initiated backchannel authentication (contract 1.58)
  //
  // On this handle because §33.6 puts them beside `oidcExchange` and
  // `deviceAuthorize`. The client always authenticates — by its
  // `clientSecret` (client_secret_post) or, for a `tls_client_auth` client,
  // by the session's §6.1 client certificate (`client_id` only); a client
  // with neither is refused locally. `private_key_jwt` client authentication
  // is not implemented by this SDK (§21.8 is informative).
  // -------------------------------------------------------------------------

  /**
   * `POST /oauth2/bc-authorize` (CIBA Core §7, CONTRACT.md §33.1) — ask AXIAM
   * to authenticate a user **on another device**.
   *
   * @remarks
   * Form-encoded; `tenant_id` in the query, never the body; the endpoint is
   * discovery's `backchannel_authentication_endpoint`, or its
   * `mtls_endpoint_aliases` entry on an mTLS call. Exactly the members set are
   * sent — or, with `signer`, only client authentication and `request`, a JWS
   * carrying every member (`requested_expiry` as a number) plus `iss` =
   * `clientId`, `aud` = discovery `issuer`, `iat` = `nbf` = now, `exp` = now +
   * 300 s and a fresh 128-bit `jti`.
   *
   * **Never retried** — not on a transport error, a `5xx` or a `429` (§33.7
   * rule 1): every accepted call stores a request and may notify a person. On
   * a lost answer, let it expire and ask again deliberately.
   *
   * **A success proves nothing about the user** (§33.3 rule 4): AXIAM answers
   * a hint naming nobody, a locked user and a real one identically.
   *
   * @throws AuthError (local) when the client has no credential, or the
   *   server advertises no CIBA endpoint.
   * @throws ValidationError (local) for both or neither hint, or a ping-mode
   *   request without a non-empty `clientNotificationToken`.
   * @throws OAuthProtocolError for a body carrying `error`, at any status —
   *   `invalid_binding_message` with its description, a `429`
   *   `rate_limit_exceeded`; otherwise §2 (`503` is `NetworkError`).
   */
  async cibaInitiate(params: CibaInitiateParams): Promise<CibaInitiateResponse> {
    const operation = 'ciba_initiate';
    const auth = this.#cibaClientAuth(operation);
    const hasLogin = typeof params.loginHint === 'string';
    const hasIdToken = typeof params.idTokenHint === 'string';
    if (hasLogin === hasIdToken) {
      throw cibaRefusal(operation, 'login_hint', 'set exactly one of loginHint and idTokenHint');
    }
    if (params.delivery?.mode === 'ping') {
      const token = params.delivery.clientNotificationToken;
      if (!(token instanceof Sensitive) || typeof token.expose() !== 'string' || token.expose() === '') {
        throw cibaRefusal(
          operation,
          'client_notification_token',
          'a ping-mode request needs a non-empty clientNotificationToken: without one AXIAM has nothing to ping with',
        );
      }
    }
    const configuration = await this.#configuration(params.configuration);
    const endpoint = this.#optionalEndpoint(configuration, 'backchannel_authentication_endpoint');
    if (!endpoint) {
      throw new AuthError(
        "the authorization server's discovery document advertises no backchannel_authentication_endpoint: " +
          'this server does not support CIBA (CONTRACT.md §33.1)',
      );
    }
    const url = this.#endpointUrl(endpoint, params.tenantId);

    const form = new URLSearchParams();
    form.set('client_id', auth.clientId);
    if (auth.clientSecret !== undefined) form.set('client_secret', auth.clientSecret);
    if (params.signer) {
      const nowSec = Math.floor(Date.now() / 1000);
      const claims: Record<string, unknown> = {};
      for (const [k, v] of cibaMembers(params)) claims[k] = v;
      if (params.requestedExpiry !== undefined) claims.requested_expiry = params.requestedExpiry;
      claims.iss = auth.clientId;
      claims.aud = configuration.issuer;
      claims.iat = nowSec;
      claims.nbf = nowSec;
      claims.exp = nowSec + SIGNED_REQUEST_LIFETIME_SECS;
      claims.jti = randomBytes(16).toString('hex');
      const request = await params.signer.sign(claims);
      form.set('request', request.expose());
    } else {
      for (const [k, v] of cibaMembers(params)) form.set(k, v);
    }

    // One request, whatever happens to it (§33.7 rule 1).
    const response = await this.#postCibaForm(url, form, operation);
    if (response.status < 200 || response.status >= 300) throw cibaError(operation, response);
    const data = jsonBody(response.data) as { auth_req_id?: unknown; expires_in?: unknown; interval?: unknown } | undefined;
    if (!data || typeof data.auth_req_id !== 'string' || typeof data.expires_in !== 'number') {
      throw new NetworkError('ciba_initiate: the response is not a CibaInitiateResponse');
    }
    return {
      authReqId: new Sensitive(data.auth_req_id),
      expiresIn: data.expires_in,
      interval: typeof data.interval === 'number' && data.interval > 0 ? data.interval : DEFAULT_CIBA_INTERVAL_SECS,
      receivedAt: Date.now(),
    };
  }

  /**
   * `POST /oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba`
   * (CIBA Core §10.1, CONTRACT.md §33.1) — **one** token request.
   *
   * @remarks
   * The answers of §33.3 rule 6 surface as {@link OAuthProtocolError}:
   * `authorization_pending` and `slow_down` (non-terminal), `access_denied` and
   * `expired_token` (terminal and distinct — {@link isAccessDenied},
   * {@link isExpiredToken}), `invalid_grant`, `rate_limit_exceeded`. None of
   * them is retried. A transport failure, `408`, bodiless `429` or `5xx` —
   * **whatever its body**, `500 {"error":"server_error"}` included (§34.2 P8)
   * — is retried per §16 within the call; no other `4xx` is.
   *
   * A `200` is the §12 token set; its ID token is validated as for every other
   * grant (no nonce). **Store the returned tokens before anything else**: a
   * request is redeemed once, and a second `cibaPoll` for it is
   * `invalid_grant` (§33.7 rule 7). The tokens are returned, never adopted as
   * this client's credential.
   */
  async cibaPoll(params: CibaPollParams): Promise<OidcTokenSet> {
    return this.#cibaPoll(params, undefined);
  }

  /** {@link cibaPoll}; `bound` is `cibaAwait`'s deadline, which a §16 retry inside the poll must not pass. */
  async #cibaPoll(params: CibaPollParams, bound: PollDeadline | undefined): Promise<OidcTokenSet> {
    const operation = 'ciba_poll';
    const auth = this.#cibaClientAuth(operation);
    const configuration = await this.#configuration(params.configuration);
    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), params.tenantId);
    const form = new URLSearchParams();
    form.set('grant_type', CIBA_GRANT_TYPE);
    form.set('auth_req_id', params.authReqId.expose());
    form.set('client_id', auth.clientId);
    if (auth.clientSecret !== undefined) form.set('client_secret', auth.clientSecret);

    const outcome = await withRetry<{ wire?: TokenResponseWire; error?: AxiamError }>(
      async () => {
        const response = await this.#postCibaForm(url, form, operation);
        if (response.status >= 200 && response.status < 300) {
          // §33.7 rule 7: consume the 200 before anything else — and a body
          // that does not parse is not retried, since the server may already
          // have redeemed the request.
          const wire = jsonBody(response.data) as TokenResponseWire | undefined;
          if (!wire || typeof wire.access_token !== 'string') {
            return { error: new NetworkError('ciba_poll: the response is not a TokenResponse') };
          }
          return { wire };
        }
        // §33.7 rule 5, §34.2 P8: a 5xx is transient whatever its body —
        // AXIAM's own token endpoint answers `500 {"error":"server_error"}` —
        // so it is retried under §16 before any `error` member is read.
        if (response.status >= 500) {
          throw transient(retryableNetworkError(`${operation}: HTTP ${response.status}`, response));
        }
        if (response.status >= 300 && response.status < 400) {
          return { error: redirectRefused(operation, response.status) };
        }
        const protocol = oauth2ErrorFromBody(
          jsonBody(response.data),
          response.status === 429 ? retryAfterMs(response) : undefined,
        );
        if (protocol) return { error: protocol }; // decisive, never retried
        if (statusIsRetryable(response.status)) {
          throw transient(retryableNetworkError(`${operation}: HTTP ${response.status}`, response));
        }
        return { error: mapHttpStatusToError(response.status, `${operation}: HTTP ${response.status}`) };
      },
      {
        idempotent: true,
        operation,
        enabled: this.#session.retryEnabled,
        telemetry: this.#session.telemetry.dispatcher,
        ...(bound !== undefined ? deadlineBoundedRetry(bound, 'CIBA request') : {}),
      },
    );
    if (outcome.error) throw outcome.error;
    return this.#toTokenSet(outcome.wire as TokenResponseWire, configuration, undefined);
  }

  /**
   * Poll for `initiated`'s outcome until it is decided or expires (§33.1,
   * §33.7). Surfaces nothing to the user — AXIAM notified them.
   *
   * @remarks
   * - The first poll waits one `interval` (the response's, or 5 s); polling
   *   earlier only earns `slow_down` and a longer wait.
   * - `slow_down` adds 5 s to the interval, cumulatively and permanently;
   *   `authorization_pending` never lowers it.
   * - `rate_limit_exceeded`, and a transport failure or `5xx` that outlived
   *   §16's retries inside {@link cibaPoll}, are not terminal: the loop waits
   *   the interval and polls again.
   * - Polling stops at `receivedAt + expiresIn`, even if the server has not
   *   said `expired_token`: when the next wait would reach the deadline, the
   *   same `expired_token` is raised locally, without a request. A §16 retry
   *   inside {@link cibaPoll} is bounded the same way (§34.2 P10): a wait that
   *   would reach the deadline is not served and nothing is sent after it.
   * - `access_denied`, `expired_token`, `invalid_grant` and any other answer
   *   end the loop.
   *
   * Returns the token set without adopting it as this client's credential —
   * the posture of `deviceLogin` and `loginClientCredentials`.
   *
   * **Ping mode:** do not loop. Answer the ping (`cibaHandlePing`) with `204`,
   * then call {@link cibaPoll} once — and once more at `interval` if that
   * answered `authorization_pending` or `slow_down`. Fall back to this loop
   * once half of `expiresIn` has passed without a ping: a ping is delivered at
   * least once, never exactly once, and may not arrive at all (§33.7 rule 6).
   */
  async cibaAwait(initiated: CibaInitiateResponse, params: CibaAwaitParams = {}): Promise<OidcTokenSet> {
    const clock = this.#sessionClock(params.clock ?? SYSTEM_CIBA_CLOCK);
    const configuration = await this.#configuration(params.configuration);
    const deadline = initiated.receivedAt + initiated.expiresIn * 1000;
    let interval = initiated.interval > 0 ? initiated.interval : DEFAULT_CIBA_INTERVAL_SECS;
    for (;;) {
      const waitMs = interval * 1000;
      if (clock.now() + waitMs >= deadline) {
        throw new OAuthProtocolError(
          'expired_token',
          'the CIBA request expired before it was decided (client-side deadline from expires_in; CONTRACT.md §33.7 rule 4)',
        );
      }
      await clock.sleep(waitMs);
      try {
        const tokens = await this.#cibaPoll(
          {
            authReqId: initiated.authReqId,
            configuration,
            ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
          },
          { deadline, clock },
        );
        clock.check();
        return tokens;
      } catch (err) {
        if (err instanceof OAuthProtocolError) {
          if (err.error === 'authorization_pending' || err.error === 'rate_limit_exceeded') continue;
          if (err.error === 'slow_down') {
            interval += CIBA_SLOW_DOWN_INCREMENT_SECS; // cumulative, never reset
            continue;
          }
          throw err;
        }
        if (err instanceof NetworkError && TRANSIENT_POLL_FAILURES.has(err)) continue;
        throw err;
      }
    }
  }

  /**
   * Check a ping AXIAM delivered to your notification endpoint and return the
   * `auth_req_id` it names (CIBA Core §10.2, CONTRACT.md §33.1). **No I/O.**
   *
   * @param headers the request's headers — prefer Node's `req.rawHeaders`,
   *   which keeps a duplicated `Authorization` that `req.headers` drops.
   * @param body the raw body (`string` / `Uint8Array`) or an already-parsed object.
   * @param expectedToken the `clientNotificationToken` you sent with the request.
   *
   * @remarks
   * 1. Exactly one `Authorization` header, `Bearer` (any case), one space, and
   *    the token — compared in constant time (`crypto.timingSafeEqual`).
   *    Otherwise `AuthError`, whose message names no value.
   * 2. A JSON object with a non-empty string `auth_req_id`; any other member
   *    is ignored. Otherwise a local `ValidationError`.
   *
   * It neither answers the HTTP request nor calls the token endpoint: answer
   * `204` as soon as this returns, **then** {@link cibaPoll} — AXIAM retries a
   * ping that is not answered quickly, and the ping says only that the
   * request was decided, never how. Nor does it check that the `auth_req_id`
   * is one you issued: the token endpoint answers `invalid_grant` for any
   * other.
   */
  cibaHandlePing(
    headers: CibaPingHeaders,
    body: string | Uint8Array | Record<string, unknown>,
    expectedToken: Sensitive<string>,
  ): Sensitive<string> {
    const refused = (): AuthError =>
      new AuthError('ciba ping refused: the Authorization header is not the expected bearer (CONTRACT.md §33.1)');
    const values = authorizationValues(headers);
    if (values.length !== 1) throw refused();
    const value = values[0]!;
    const space = value.indexOf(' ');
    if (space < 0) throw refused();
    const scheme = value.slice(0, space);
    const token = value.slice(space + 1);
    if (scheme.toLowerCase() !== 'bearer' || token === '') throw refused();
    const expected = expectedToken instanceof Sensitive ? expectedToken.expose() : undefined;
    if (typeof expected !== 'string' || expected === '') throw refused();
    if (!constantTimeEqual(token, expected)) throw refused();

    let parsed: unknown = body;
    if (typeof body === 'string' || body instanceof Uint8Array) {
      try {
        parsed = JSON.parse(typeof body === 'string' ? body : Buffer.from(body).toString('utf8'));
      } catch {
        throw cibaRefusal('ciba_handle_ping', 'body', 'the ping body is not JSON');
      }
    }
    const id =
      parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>).auth_req_id
        : undefined;
    if (typeof id !== 'string' || id === '') {
      throw cibaRefusal('ciba_handle_ping', 'auth_req_id', 'the ping body carries no non-empty auth_req_id string');
    }
    return new Sensitive(id);
  }

  /** The client's credential for the CIBA calls (§33.1): never anonymous. */
  #cibaClientAuth(operation: string): { clientId: string; clientSecret?: string } {
    const secret = this.#options.clientSecret;
    if (secret !== undefined) {
      return { clientId: this.#options.clientId, clientSecret: exposeSecret(secret) };
    }
    if (this.#session.presentsClientCertificate) {
      // tls_client_auth: the certificate is the credential; client_id only.
      return { clientId: this.#options.clientId };
    }
    throw new AuthError(
      `${operation} requires client authentication: a CIBA client is never public — construct the OidcClient ` +
        'with a clientSecret, or the session with a §6.1 client certificate (CONTRACT.md §33.1)',
    );
  }

  /**
   * POST a CIBA form through the session transport (§5 `X-Tenant-ID`, §6 TLS)
   * with every status resolved, so the CIBA error mapping — `error` at any
   * status, §33.4 — decides, and a `401` never enters the §9 guard. A transport
   * failure becomes a `NetworkError` that carries no axios cause: its `config`
   * holds the form, and the form holds the client secret.
   */
  async #postCibaForm(url: string, form: URLSearchParams, operation: string): Promise<AxiosResponse<unknown>> {
    try {
      return await this.#session.axios.post<unknown>(url, form.toString(), {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        validateStatus: () => true,
        maxRedirects: 0,
      });
    } catch (err) {
      const code =
        err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string'
          ? ` (${(err as { code: string }).code})`
          : '';
      throw transient(new NetworkError(`${operation}: the request failed before any response arrived${code}`));
    }
  }

  /**
   * One device-poll attempt under §16 (CONTRACT.md §14.2 rule 6, §16.2; C164-25): a `5xx` or
   * a transport failure is retried **inside** the poll (three requests in all, the `Retry-After`
   * a floor) before it surfaces as a `NetworkError`; the loop then takes its next interval. A
   * `429` is never retried here — it is rule 9's wait, the loop's — nor is any answer the
   * server decided (`400`, `401`).
   */
  async #postDevicePoll(
    url: string,
    form: URLSearchParams,
    bound: PollDeadline | undefined,
  ): Promise<TokenResponseWire> {
    const operation = 'device_poll';
    const outcome = await withRetry<{ wire?: TokenResponseWire; error?: AxiamError }>(
      async () => {
        try {
          const response = await this.#session.axios.post<TokenResponseWire>(url, form.toString(), {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            maxRedirects: 0,
          });
          return { wire: response.data };
        } catch (err) {
          // Already an SDK error (the response interceptor mapped it): a decided answer.
          if (err instanceof AxiamError) return { error: err };
          const status = axiosStatus(err);
          const response = (err as { response?: AxiosResponse }).response;
          if (status === undefined) {
            throw new NetworkError(`${operation}: the request failed before any response arrived`, sanitizeAxiosError(err));
          }
          if (status >= 500) {
            throw retryableNetworkError(`${operation}: HTTP ${status}`, response);
          }
          return { error: pollRateLimit(err) ?? mapOidcError(err, url, 'token request failed') };
        }
      },
      {
        idempotent: true,
        operation,
        enabled: this.#session.retryEnabled,
        telemetry: this.#session.telemetry.dispatcher,
        ...(bound !== undefined ? deadlineBoundedRetry(bound, 'device authorization') : {}),
      },
    );
    if (outcome.error) throw outcome.error;
    return outcome.wire!;
  }

  /** POST a form body to the token endpoint from the discovery document. */
  async #postToken(
    configuration: OidcConfiguration,
    form: URLSearchParams,
    tenantId: string | undefined,
  ): Promise<TokenResponseWire> {
    const url = this.#endpointUrl(this.#requiredEndpoint(configuration, 'token_endpoint'), tenantId);
    const response = await this.#postForm<TokenResponseWire>(url, form, 'token request failed');
    return response.data;
  }

  /**
   * Convert a `TokenResponse` into an {@link OidcTokenSet}, validating any
   * `id_token` first (§12.4). Validation precedes construction, so a failure
   * discards the whole set — the caller never sees the access or refresh token
   * from a response whose ID token was rejected (§12.4 rule 7).
   */
  async #toTokenSet(
    wire: TokenResponseWire,
    configuration: OidcConfiguration,
    nonce: string | undefined,
  ): Promise<OidcTokenSet> {
    let idClaims: IdTokenClaims | undefined;
    if (wire.id_token) {
      idClaims = await this.#verifierFor(configuration.jwks_uri).verifyIdToken(wire.id_token, {
        issuer: configuration.issuer,
        clientId: this.#options.clientId,
        ...(nonce !== undefined ? { nonce } : {}),
        ...(this.#options.clockSkewSec !== undefined ? { clockSkewSec: this.#options.clockSkewSec } : {}),
      });
    }

    return {
      accessToken: new Sensitive(wire.access_token),
      tokenType: wire.token_type,
      expiresIn: wire.expires_in,
      ...(wire.scope != null ? { scope: wire.scope } : {}),
      ...(wire.refresh_token != null ? { refreshToken: new Sensitive(wire.refresh_token) } : {}),
      ...(wire.id_token != null ? { idToken: new Sensitive(wire.id_token) } : {}),
      ...(idClaims !== undefined ? { idClaims } : {}),
    };
  }

  /** Lazily build (and reuse) the JWKS verifier for a `jwks_uri` (§12.3 rule 6). */
  #verifierFor(jwksUri: string): JwksVerifier {
    const existing = this.#verifiers.get(jwksUri);
    if (existing) {
      return existing;
    }
    const verifier = createJwksVerifier(jwksUri, nodeTlsOptionsOf(this.#session, jwksUri));
    this.#verifiers.set(jwksUri, verifier);
    return verifier;
  }

  /**
   * The RFC 8705 §5 alias for `name`, or `undefined` when this call is not
   * going over mutual TLS or the document publishes no aliases (CONTRACT.md
   * §21.3 rule 2).
   *
   * Three things this deliberately does NOT do, each of them a documented way
   * to get rule 2 wrong:
   *
   *   * It never treats an absent `mtls_endpoint_aliases` as an error. Absence
   *     means "no separate mTLS host", not "mTLS unsupported" — a deployment
   *     running `client_auth = optional` on one listener serves both
   *     populations at the conventional endpoints and correctly publishes
   *     nothing.
   *   * It is keyed by {@link MtlsEndpointAliases}, so only the seven aliasable
   *     endpoints can reach it. `authorization_endpoint`,
   *     `end_session_endpoint` and `jwks_uri` are unrepresentable here rather
   *     than merely unused: they are front-channel or public, and an mTLS host
   *     would raise a certificate-chooser dialog in the user's browser.
   *   * It never touches `issuer`, which is an identifier and not an endpoint.
   *     §10.1 rule 3 still compares a token's `iss` to `configuration.issuer`
   *     by exact string, including for a token minted at an alias endpoint.
   *
   * An alias that IS present and cannot carry a certificate throws
   * (§21.3.1 vector C, contract 1.43) — see {@link assertUsableMtlsAlias}.
   */
  #aliasFor(
    configuration: OidcConfiguration,
    name: keyof MtlsEndpointAliases,
    replaces: string | undefined,
  ): string | undefined {
    if (!this.#session.presentsClientCertificate) {
      // A client with no certificate does not read the member at all — not
      // even to validate it. A deployment whose aliases are malformed must not
      // break the clients that never use them.
      return undefined;
    }
    const alias = configuration.mtls_endpoint_aliases?.[name];
    if (alias === undefined) {
      return undefined;
    }
    assertUsableMtlsAlias(alias, replaces);
    return alias;
  }

  /** An always-advertised endpoint, preferring its §21.3 rule 2 mTLS alias. */
  #requiredEndpoint(
    configuration: OidcConfiguration,
    name: 'token_endpoint' | 'userinfo_endpoint' | 'revocation_endpoint' | 'introspection_endpoint',
  ): string {
    const endpoint = this.#aliasFor(configuration, name, configuration[name]) ?? configuration[name];
    assertSecureUrl(name, endpoint);
    return endpoint;
  }

  /**
   * A conditionally-advertised endpoint, preferring its §21.3 rule 2 mTLS
   * alias. `undefined` still means "this server does not support the feature" —
   * the caller raises that, and never concatenates a URL onto the issuer.
   */
  #optionalEndpoint(
    configuration: OidcConfiguration,
    name:
      | 'device_authorization_endpoint'
      | 'pushed_authorization_request_endpoint'
      | 'backchannel_authentication_endpoint',
  ): string | undefined {
    const endpoint = this.#aliasFor(configuration, name, configuration[name]) ?? configuration[name];
    if (endpoint !== undefined) assertSecureUrl(name, endpoint);
    return endpoint;
  }

  /**
   * Build the final endpoint URL: the discovery document's endpoint plus the
   * mandatory `?tenant_id=<uuid>` query parameter (§12.1 note 2). Existing
   * query parameters on the endpoint are preserved.
   */
  #endpointUrl(endpoint: string, tenantId: string | undefined): string {
    const url = new URL(endpoint);
    url.searchParams.set('tenant_id', this.#resolveTenantId(tenantId));
    return url.toString();
  }

  #tenantCandidate(explicit: string | undefined): string | undefined {
    return explicit ?? this.#options.tenantId ?? this.#session.tenantId ?? this.#session.resolvedTenantId;
  }

  /** The tenant UUID a `/oauth2` call would name, or `undefined` when it would be refused. @internal */
  resolveTenant(explicit?: string): string | undefined {
    const candidate = this.#tenantCandidate(explicit);
    return candidate !== undefined && UUID_RE.test(candidate) ? candidate : undefined;
  }

  /**
   * Resolve the tenant UUID for the `tenant_id` query parameter (§12.3
   * rule 4): the explicit argument, else the client-level `tenantId`, else the
   * session's `tenantId`, else the tenant an earlier login resolved — and only
   * ever a UUID. A slug-only client that never signed in raises the taxonomy
   * error client-side, with no wire call, rather than sending a slug where the
   * server requires a UUID.
   */
  #resolveTenantId(explicit: string | undefined): string {
    const candidate = this.#tenantCandidate(explicit);
    if (!candidate) {
      throw new AuthError(
        'this operation requires a tenant_id UUID for the /oauth2 query parameter: pass tenantId explicitly, ' +
          'or construct the client with the tenantId (UUID) form (CONTRACT.md §12.3 rule 4).',
      );
    }
    if (!UUID_RE.test(candidate)) {
      throw new AuthError(
        'tenant_id must be a UUID for the /oauth2 query parameter; a tenant slug cannot be substituted ' +
          '(CONTRACT.md §12.3 rule 4).',
      );
    }
    return candidate;
  }

  /**
   * Add `client_secret` to a form body for a confidential client, and omit it
   * entirely for a public client — §12.1 forbids sending an empty/null value
   * for an absent optional field.
   */
  #appendClientSecret(form: URLSearchParams): void {
    const secret = this.#options.clientSecret;
    if (secret !== undefined) {
      form.set('client_secret', exposeSecret(secret));
    }
  }

  /** The `client_secret` for an operation that cannot be performed without one (§12.1 note 4). */
  #requireClientSecret(operation: string): string {
    const secret = this.#options.clientSecret;
    if (secret === undefined) {
      throw new AuthError(
        `${operation} requires confidential-client credentials: construct the OidcClient with a clientSecret ` +
          '(CONTRACT.md §12.1 note 4).',
      );
    }
    return exposeSecret(secret);
  }

  /**
   * `clock` for one device or CIBA loop, which acts for the session it began under: once that
   * session changes, or the client is closed, every wait ends with `AuthError`, and so does the
   * loop's result (§9 rule 10). The waits of a poll's own §16 retry go through it too.
   */
  #sessionClock<C extends { now(): number; sleep(ms: number): Promise<void> }>(
    clock: C,
  ): { now(): number; sleep(ms: number): Promise<void>; check(): void } {
    const epoch = this.#session.credentialEpoch;
    const check = (): void => {
      if (this.#session.closed || this.#session.credentialEpoch !== epoch) {
        throw new AuthError('the session changed, or the client was closed, while polling');
      }
    };
    return {
      now: () => clock.now(),
      sleep: async (ms) => {
        await clock.sleep(ms);
        check();
      },
      check,
    };
  }

  /** GET through the session transport, mapping failures onto the §2 taxonomy. */
  async #get<T>(url: string, fallbackMessage: string, config?: AxiosRequestConfig): Promise<AxiosResponse<T>> {
    try {
      return await this.#session.axios.get<T>(url, config);
    } catch (err) {
      throw mapOidcError(err, url, fallbackMessage);
    }
  }

  /** POST a form-encoded body (§12.1 note 1) through the session transport. */
  async #postForm<T>(
    url: string,
    form: URLSearchParams,
    fallbackMessage: string,
  ): Promise<AxiosResponse<T>> {
    const config: AxiosRequestConfig = {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      // §12.1 rule 3 (C165-14): never follow a redirect from an `/oauth2/*` POST.
      maxRedirects: 0,
    };
    try {
      return await this.#session.axios.post<T>(url, form.toString(), config);
    } catch (err) {
      // §2 / §14.2 rule 9 (C164-23): a `429` carrying an `error` member from one of the OAuth2
      // form endpoints (token, device authorization, introspection, revocation, PAR, exchange)
      // is that OAuth2 error (AXIAM's own is `{"error":"rate_limit_exceeded"}`, with no
      // description), not a bare `NetworkError`. Gated by the call site, not `mapOidcError`, which
      // also maps discovery, the federation routes and UMA, where a `429` stays a `NetworkError`
      // (C164-31). A 5xx stays one whatever its body (§14.2 rule 6).
      if (axiosStatus(err) === 429) {
        const raw = (err as { response?: AxiosResponse }).response;
        const protocol = oauth2ErrorFromBody(axiosBody(err), raw ? retryAfterMs(raw) : undefined);
        if (protocol) throw protocol;
      }
      throw mapOidcError(err, url, fallbackMessage);
    }
  }

  /**
   * The shared body of the federation POSTs that establish a session: one
   * wire call, then the same post-login sync `login()`/`verifyMfa()` perform
   * (§4, §3) — reading the freshly-set `axiam_csrf`/`axiam_access` cookies out
   * of the jar.
   */
  /**
   * CONTRACT.md §5.2 rule 1 (C-12 question 5): a federation sign-in completes a
   * new session, possibly as a different principal, and its response carries no
   * LoginUserInfo. Forget what the previous login reported, so `actingTenant()`
   * does not gate on a stale principal and sends the header for the server to
   * decide, and drop the §17 memo, whose entries answered for that principal.
   * Called only after the server accepted the completion; a refused one
   * establishes no session and changes nothing.
   */
  #forgetPreviousPrincipal(): void {
    this.#session.principalScope = undefined;
    this.#session.decisionMemo.clear();
    // CONTRACT 1.52 N4.4 (C-12): an SSO/federation completion is one of the
    // session-establishing calls that REPLACES a previously-adopted device
    // credential. Without this, a client that had called
    // authenticateDevice() and then completed a federation sign-in kept
    // riding the stale device token on every later request —
    // installDeviceTokenInterceptor sends it unconditionally whenever
    // `deviceAccessToken` is set, regardless of what new session was just
    // established.
    // CONTRACT 1.52 N4.4 (C-12): an SSO/federation completion is one of the
    // session-establishing calls that REPLACES a previously-adopted device
    // credential. Without this, a client that had called
    // authenticateDevice() and then completed a federation sign-in kept
    // riding the stale device token on every later request —
    // installDeviceTokenInterceptor sends it unconditionally whenever
    // `deviceAccessToken` is set, regardless of what new session was just
    // established.
    this.#session.deviceAccessToken = undefined;
    this.#session.clientAccessToken = undefined;
  }

  async #completeFederationSession(
    url: string,
    body: Record<string, string>,
    fallbackMessage: string,
  ): Promise<SsoCompleteResult> {
    return this.#session.changeCredentials(async (signIn) => {
      const response = await this.#postJson<SsoLoginSuccessResponseWire>(
        url,
        body,
        fallbackMessage,
        this.#session.signInConfig(signIn, 'session_id'),
      );
      this.#session.requireLive(signIn);

      this.#session.authenticated = true;
      this.#session.adoptIdentity();
      this.#forgetPreviousPrincipal();
      await this.#session.onAuthenticated?.();

      return {
        userId: response.data.user_id,
        sessionId: response.data.session_id,
        expiresIn: response.data.expires_in,
        redirectUri: response.data.redirect_uri,
      };
    });
  }

  /** POST a JSON body (the federation endpoints) through the session transport. */
  async #postJson<T>(
    url: string,
    body: Record<string, string>,
    fallbackMessage: string,
    config?: AxiosRequestConfig,
  ): Promise<AxiosResponse<T>> {
    this.#session.ensureOpen();
    try {
      return await this.#session.axios.post<T>(url, body, config);
    } catch (err) {
      throw mapOidcError(err, url, fallbackMessage);
    }
  }
}

/**
 * Normalize the requested scope to a space-separated string that always
 * contains `openid` (§12.1 rule 4 — the helper adds it when the caller omits
 * it). Duplicate entries are collapsed so `"openid openid profile"` cannot be
 * produced.
 */
function normalizeScope(scope: string | string[] | undefined): string {
  const requested = Array.isArray(scope) ? scope : (scope ?? '').split(' ');
  const values = requested.map((value) => value.trim()).filter(Boolean);
  if (!values.includes(OPENID_SCOPE)) {
    values.unshift(OPENID_SCOPE);
  }
  return [...new Set(values)].join(' ');
}

/**
 * Build an {@link OidcClient} on an existing session (CONTRACT.md §12).
 *
 * @param session the session the rest of the SDK already uses — normally a
 *   `NodeSession` from `createNodeSession`, so the §4 cookie jar is in place
 *   for `ssoComplete` (its session arrives as `Set-Cookie`).
 * @param options the relying party's `clientId`, optional `clientSecret`, and
 *   optional tenant/TTL/skew overrides.
 *
 * @example
 * ```ts
 * import { createNodeSession, createOidcClient } from 'axiam-sdk/node';
 *
 * const session = createNodeSession({ baseUrl, tenantId, orgId });
 * const oidc = createOidcClient(session, {
 *   clientId: process.env.AXIAM_CLIENT_ID!,
 *   clientSecret: process.env.AXIAM_CLIENT_SECRET,
 * });
 * ```
 */
export function createOidcClient(session: SharedSession, options: OidcClientOptions): OidcClient {
  return new OidcClient(session, options);
}

/**
 * Constant-time string comparison for `cibaHandlePing` (§33.1 rule 1):
 * `crypto.timingSafeEqual` over the UTF-8 bytes. A length mismatch is
 * answered `false` after comparing the presented value with itself, so the
 * time taken does not depend on where the two first differ.
 */
function constantTimeEqual(token: string, expectedToken: string): boolean {
  const presented = Buffer.from(token, 'utf8');
  const expected = Buffer.from(expectedToken, 'utf8');
  if (presented.length !== expected.length) {
    timingSafeEqual(presented, presented);
    return false;
  }
  return timingSafeEqual(presented, expected);
}
