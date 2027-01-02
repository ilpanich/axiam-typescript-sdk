// AXIAM SDK — Node entry (`axiam-sdk/node`), Node-only opt-in subpath.
//
// The Node persona's REST construction path (SDK-Q05): `createNodeClient`
// builds an `AxiamClient` backed by a `NodeSession` (tough-cookie jar +
// CSRF/refresh token sync) so httpOnly login/refresh cookies persist under
// Node. Importing this entry pulls in the Node-only deps (tough-cookie, jose,
// node:https) — it is NOT reachable from the browser-safe `.`/`/rest` entries,
// which keep bundling zero Node dependencies (SC#1, D-01/D-25).

export { createNodeClient, createNodeSession, NodeSession } from './session.js';
export { TokenManager } from './tokenManager.js';
// CONTRACT.md §10.4 (contract 1.44) — the optional session-revocation feed
// poller. Off unless a caller attaches one to a guard's session.
export {
  DEFAULT_POLL_INTERVAL_MS,
  MAX_ENTRIES,
  MIN_POLL_INTERVAL_MS,
  RevocationFeed,
} from './revocationFeed.js';
export type { RevocationFeedOptions } from './revocationFeed.js';
export {
  createVerifier,
  createJwksVerifier,
  assertTenantClaim,
  // §10.1 rules 10–12 — the token must be an access token (contract 1.68).
  assertAccessTokenHeader,
  assertNoPurposeClaim,
  isAccessTokenTyp,
  // §10.1 rule 9 — sender-constrained tokens (contract 1.15).
  verifyCertificateBinding,
  // Rule 9 extended for DPoP (contract 1.16). The full rule; prefer it over
  // `verifyCertificateBinding` unless your transport cannot produce a DPoP
  // thumbprint at all.
  verifyTokenBinding,
  certificateThumbprintS256,
  type CnfClaim,
  type PresentedProofs,
  CLOCK_SKEW_LEEWAY_SEC,
  type AccessTokenExpectations,
  type Verifier,
  type IdTokenVerifier,
  type JwksVerifier,
  type JwksTlsOptions,
  type AxiamClaims,
  JWKS_PATH,
} from './jwks.js';
// DPoP proof verification (CONTRACT.md §21.7.2, RFC 9449). `verifyDpopProof`
// returns the proof key's thumbprint, which is what `verifyTokenBinding`
// above expects as `dpopThumbprint` — the two are meant to be used together,
// and the thumbprint only ever originates from a proof that verified.
export {
  verifyDpopProof,
  InMemoryJtiStore,
  jwkThumbprintS256,
  accessTokenHash,
  canonicalHtu,
  DPOP_IAT_LEEWAY_SEC,
  type JtiStore,
  type DpopVerifyOptions,
} from './dpop.js';
// OIDC / SSO relying-party helpers (CONTRACT.md §12). Node-only: PKCE needs
// node:crypto and ID-token validation needs jose, so these deliberately do
// NOT hang off the browser-safe AxiamClient (see src/node/oidc.ts's header).
export {
  createOidcClient,
  normalizeOrigin,
  OidcClient,
  type OidcClientOptions,
  DISCOVERY_PATH,
  MIN_DISCOVERY_TTL_MS,
  SSO_CALLBACK_PATH,
  SSO_START_PATH,
  SSO_HANDOFF_PATH,
  SSO_OAUTH2_CALLBACK_PATH,
  SSO_OAUTH2_START_PATH,
  SSO_PROVIDERS_PATH,
  ACCESS_TOKEN_TYPE,
  BACKCHANNEL_LOGOUT_EVENT,
  DEFAULT_POLL_INTERVAL_SECS,
  DEVICE_CODE_GRANT_TYPE,
  JWT_TOKEN_TYPE,
  MAX_LOGOUT_TOKEN_AGE_SECS,
  PollSchedule,
  SLOW_DOWN_INCREMENT_SECS,
  TOKEN_EXCHANGE_GRANT_TYPE,
  UMA_TICKET_GRANT_TYPE,
  UMA_PROTECTION_SCOPE,
  UMA_CLAIM_TOKEN_FORMAT,
  umaParseChallenge,
  umaChallengeHeader,
  // §33 CIBA (contract 1.58).
  CIBA_GRANT_TYPE,
  CIBA_SLOW_DOWN_INCREMENT_SECS,
  CibaRequestSigner,
  DEFAULT_CIBA_INTERVAL_SECS,
  isAccessDenied,
  isExpiredToken,
  SIGNED_REQUEST_LIFETIME_SECS,
  PROVIDER_ID_TOKEN_GRANT_TYPE,
  type CibaSignerDescription,
  type CibaSigningKey,
} from './oidc.js';
export type {
  AuthorizationRequest,
  IntrospectionResult,
  IntrospectParams,
  LoginClientCredentialsParams,
  LoginWithProviderIdTokenOptions,
  ProviderNonce,
  MtlsEndpointAliases,
  OidcBeginParams,
  OidcConfiguration,
  OidcExchangeParams,
  OidcRefreshParams,
  OidcTokenSet,
  RevokeParams,
  SsoCompleteParams,
  SsoCompleteResult,
  SsoStartParams,
  SsoStartResult,
  FederationProvider,
  FederationProviderList,
  SsoCompleteHandoffParams,
  SsoCompleteOauth2Params,
  SsoProvidersParams,
  SsoStartOauth2Params,
  DeviceAuthorization,
  DeviceAuthorizeParams,
  // §26 pushed authorization requests (RFC 9126).
  OidcParParams,
  PushedAuthorizationRequest,
  // §33 CIBA (contract 1.58).
  CibaAwaitParams,
  CibaClock,
  CibaDelivery,
  CibaInitiateParams,
  CibaInitiateResponse,
  CibaPingHeaders,
  CibaPollParams,
  CibaSigningAlg,
  CibaUserHint,
  DeviceLoginParams,
  DevicePollParams,
  ExchangedToken,
  LogoutUrlParams,
  TokenExchangeParams,
  VerifiedLogoutToken,
  RequestedPermission,
  RequestingPartyToken,
  ResourceSet,
  RptPermission,
  UmaChallenge,
  UmaExchangeTicketParams,
} from './oidcTypes.js';
// Value exports from the same module: the §12.1 note 10 protocol discriminants
// and the note 12 handoff constants a caller driving the browser hop needs.
export {
  HANDOFF_CODE_TTL_SECS,
  HANDOFF_QUERY_PARAM,
  PROTOCOL_OAUTH2,
  PROTOCOL_OIDC_CONNECT,
  PROTOCOL_SAML,
} from './oidcTypes.js';
export {
  MemoryOidcStateStore,
  OIDC_STATE_MAX_ENTRIES,
  OIDC_STATE_TTL_MS,
  type OidcStateEntry,
  type OidcStateStore,
} from './oidcState.js';
export {
  CODE_CHALLENGE_METHOD_S256,
  computeCodeChallenge,
  CSPRNG_BYTES,
  generateCodeVerifier,
  nativeNonce,
  randomUrlSafeToken,
} from './oidcPkce.js';
export {
  ID_TOKEN_ALG,
  MAX_CLOCK_SKEW_SEC,
  type IdTokenClaims,
  type IdTokenExpectations,
} from './oidcIdToken.js';
export {
  createJar,
  wrapAxios,
  extractCookieValue,
  ACCESS_COOKIE,
  REFRESH_COOKIE,
  CSRF_COOKIE,
} from './cookieJar.js';
// Webhook signature verification (CONTRACT.md §13, T-145). Node-only: needs
// node:crypto for the HMAC/constant-time compare, so — like the OIDC helpers
// above — it deliberately does not hang off the browser-safe AxiamClient.
export {
  verifyWebhook,
  WebhookVerifyError,
  DEFAULT_WEBHOOK_TOLERANCE_SEC,
  type VerifiedWebhookEvent,
  type VerifyWebhookOptions,
  type WebhookVerifyFailureReason,
  type WebhookSignatureVersion,
} from './webhook.js';
// CONTRACT.md §32.7 (contract 1.56) — the SSF receiver helper. Node-only:
// node:crypto's Ed25519 verifies the SETs.
export {
  JWKS_REFETCH_INTERVAL_MS,
  MemoryReplayStore,
  MIN_REPLAY_WINDOW_MS,
  pushErrorCode,
  SetRefusedError,
  setErrFromReason,
  SSF_EVENT_TYPES,
  SsfReceiver,
} from './ssf.js';
export type {
  AccessTokenProvider,
  RefusedSet,
  ReplayStore,
  SecurityEvent,
  SetErr,
  SetFailureReason,
  SsfPollOptions,
  SsfPollResult,
  SsfReceiverConfig,
} from './ssf.js';
// Re-exported here (mirroring amqp/index.ts) so `verifyWebhook`'s required
// `Sensitive<string>` secret can be constructed from this same subpath
// import, without a second import from the root entry. The errors likewise:
// they are what a client of `createNodeClient` throws.
export {
  AuthError,
  AuthzError,
  SecondFactorRequired,
  AxiamError,
  NetworkError,
  OAuthProtocolError,
  Sensitive,
  type AuthzErrorDetails,
  type IdTokenFailureReason,
} from '../core/index.js';
export { ConflictError, NotFoundError, ValidationError, type FieldError } from '../management/errors.js';
export { OpaqueUnavailableError } from '../core/opaque.js';
