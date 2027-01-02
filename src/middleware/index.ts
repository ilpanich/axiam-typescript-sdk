// AXIAM SDK — middleware entry point (D-27, CONTRACT.md §10; declarative
// authorization helpers, CONTRACT.md §11).
//
// Re-exports the Express and Fastify middleware/guards plus the shared
// verify core / authz core / cookie parser they're all built on.

export {
  axiamMiddleware,
  oidcLoginHandlers,
  requireAccess,
  requireAuth,
  requireRole,
  requireScope,
  type AxiamRequest,
} from './express.js';
export {
  axiamPlugin,
  oidcLoginPlugin,
  requireAccessHook,
  requireAuthHook,
  requireRoleHook,
  requireScopeHook,
  type AxiamFastifyRequest,
  type OidcLoginRoutePaths,
  type PreHandlerHook,
} from './fastify.js';
// The §12 "Login with AXIAM" core both framework adapters above are built on.
export {
  beginOidcLogin,
  completeOidcLogin,
  isSafeReturnTo,
  oidcBindingClearCookie,
  oidcBindingCookieName,
  OIDC_BINDING_COOKIE_NAME,
  OIDC_BINDING_COOKIE_NAME_LOOPBACK,
  type OidcCallbackContext,
  type OidcCallbackQuery,
  type OidcLoginOptions,
  type OidcLoginOutcome,
  type OidcLoginSuccessBody,
} from './oidcLoginCore.js';
export { authenticateRequest, type AxiamIdentity, type VerifiableSession } from './verifyCore.js';
export type { AxiamPermission } from '../core/guardPolicy.js';
// §20.3 challenge emission, wired into the §11 guards via RequireAccessOptions.umaChallenge.
export type { UmaChallenger, UmaTicketMinter } from './authzCore.js';
// CONTRACT.md §28 (contract 1.48) — the MCP resource-server helpers: the RFC
// 9728 protected-resource metadata document, the route it is served at, and
// the RFC 6750 bearer challenge. The fourth piece of the set is not an
// operation but a middleware option, `VerifiableSession.resourceMetadataUrl`.
export {
  bearerChallenge,
  protectedResourceMetadata,
  serveProtectedResourceMetadata,
  PROTECTED_RESOURCE_METADATA_PREFIX,
  type BearerChallengeError,
  type BearerChallengeOptions,
  type McpGuardConfig,
  type McpMetadataApp,
  type ProtectedResourceMetadata,
  type ProtectedResourceMetadataDocument,
  type ProtectedResourceMetadataOptions,
} from './mcpCore.js';
// §28's refusals are §2's taxonomy, unchanged: `ValidationError`, no new type.
// Re-exported here for the same reason as the §12 types below — it is named by
// this entry point's own signatures, so it must be reachable from it or
// typedoc reports a dangling cross-module reference (and CI treats that as an
// error). Single source of truth stays `src/management/errors.ts`, where §27.4
// rule 7 introduced it.
export { ValidationError, type FieldError } from '../management/errors.js';
// Re-exported so the middleware entry point's own generated docs can resolve
// `VerifiableSession.jwksVerifier`'s `Verifier` type (and the `AxiamClaims` it
// returns) without a dangling cross-module link (`node/jwks.ts` is not itself
// a TypeDoc entry point) — single source of truth stays node/jwks.ts.
export type {
  Verifier,
  AxiamClaims,
  AccessTokenExpectations,
  // §10.1 rule 9 (contract 1.15) — `AxiamClaims.cnf`'s type. Same reason as
  // the three above: without it the generated docs carry a dangling link from
  // a claim that is load-bearing for sender-constrained tokens.
  CnfClaim,
  // Rule 9's proof bundle (contract 1.16) — `verifyTokenBinding`'s argument.
  PresentedProofs,
} from '../node/jwks.js';
// CONTRACT.md §10.1 rule 7's named clock-skew bound, rule 4's tenant
// assertion, and rule 9's sender-constraint check, re-exported so a consumer
// writing their own guard on top of `Verifier` applies the same policy the
// middleware does.
//
// Rule 9 in particular (contract 1.51 fix — see node/jwks.ts's
// `verifyAccessToken` doc and verifyCore.ts's `authenticateRequest` doc for
// the full story): `verifyAccessToken` now applies it itself, against an
// optional third `proofs` argument that defaults to `{}` (no evidence, so a
// bound token is refused). `authenticateRequest` — and so
// `axiamMiddleware`/`axiamPlugin` — passes that argument straight through,
// filled automatically from `certificateProofFromSocket` reading the
// request's own raw socket. `verifyTokenBinding` stays exported for a
// consumer writing their own guard on top of `Verifier` directly (or
// supplying evidence this middleware cannot gather on its own, such as a
// verified DPoP proof); `verifyCertificateBinding` remains for transports
// that can only ever produce a certificate — it refuses a DPoP-bound token
// rather than ignoring the half it cannot check.
export {
  assertTenantClaim,
  CLOCK_SKEW_LEEWAY_SEC,
  verifyCertificateBinding,
  verifyTokenBinding,
  certificateThumbprintS256,
} from '../node/jwks.js';
// The peer-certificate evidence source `axiamMiddleware`/`axiamPlugin` use
// automatically (contract 1.51, §10.1 rule 9) — re-exported for a consumer
// building a custom guard on `authenticateRequest` who wants the same
// evidence without re-implementing the socket read.
export {
  certificateProofFromSocket,
  type PeerCertificateSocket,
  type PeerCertificateLike,
} from './peerCertificate.js';
// Same rationale for the §12 types the login glue's own signatures reference
// (`OidcLoginOptions.client`/`.store`, `onSuccess`'s arguments): re-exported so
// this entry point's generated docs resolve them without a dangling
// cross-module link. Single source of truth stays under `src/node/`, and the
// `axiam-sdk/node` subpath is where a consumer normally imports them from.
export {
  createOidcClient,
  MIN_DISCOVERY_TTL_MS,
  OidcClient,
  type OidcClientOptions,
  // §33 CIBA (contract 1.58): what `OidcClient`'s CIBA methods name and link to.
  CibaRequestSigner,
  isAccessDenied,
  isExpiredToken,
  type CibaSignerDescription,
  type CibaSigningKey,
} from '../node/oidc.js';
// §10.4's poller (contract 1.44). `AuthzVerifiableSession.revocationFeed` names
// this type, so it must be reachable from this entry point for the same reason
// as the §12 types above: typedoc reports a dangling cross-module reference
// otherwise, and CI treats that as an error.
export {
  DEFAULT_POLL_INTERVAL_MS,
  MAX_ENTRIES,
  MIN_POLL_INTERVAL_MS,
  RevocationFeed,
} from '../node/revocationFeed.js';
export type { RevocationFeedOptions } from '../node/revocationFeed.js';
export type {
  AuthorizationRequest,
  IntrospectParams,
  IntrospectionResult,
  RptPermission,
  LoginClientCredentialsParams,
  // §37 native sign-in (contract 1.65): the options `OidcClient.loginWithProviderIdToken` names.
  LoginWithProviderIdTokenOptions,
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
  // Contract 1.38's four public login-provider operations, same rationale.
  FederationProvider,
  FederationProviderList,
  SsoCompleteHandoffParams,
  SsoCompleteOauth2Params,
  SsoProvidersParams,
  SsoStartOauth2Params,
  // §12.7/§14/§15/§20. Re-exported here for the same reason as the types above:
  // `OidcClient` is part of this entry point's public surface, so every type
  // its methods name must be reachable from here or typedoc reports a
  // dangling reference (and CI treats that as an error).
  DeviceAuthorization,
  DeviceAuthorizeParams,
  DeviceLoginParams,
  DevicePollParams,
  // §26 pushed authorization requests (RFC 9126).
  OidcParParams,
  PushedAuthorizationRequest,
  ExchangedToken,
  LogoutUrlParams,
  TokenExchangeParams,
  VerifiedLogoutToken,
  RequestedPermission,
  RequestingPartyToken,
  ResourceSet,
  UmaExchangeTicketParams,
  // §33 CIBA (contract 1.58), same rationale.
  CibaAwaitParams,
  CibaClock,
  CibaDelivery,
  CibaInitiateParams,
  CibaInitiateResponse,
  CibaPingHeaders,
  CibaPollParams,
  CibaSigningAlg,
  CibaUserHint,
} from '../node/oidcTypes.js';
// Value exports the same methods' documentation links to: the §12.1 note 10
// protocol discriminants and the note 12 handoff constants.
export {
  HANDOFF_CODE_TTL_SECS,
  HANDOFF_QUERY_PARAM,
  PROTOCOL_OAUTH2,
  PROTOCOL_OIDC_CONNECT,
  PROTOCOL_SAML,
} from '../node/oidcTypes.js';
export type { IdTokenClaims } from '../node/oidcIdToken.js';
export {
  MemoryOidcStateStore,
  OIDC_STATE_MAX_ENTRIES,
  OIDC_STATE_TTL_MS,
  type OidcStateEntry,
  type OidcStateStore,
} from '../node/oidcState.js';
export {
  assertAuthzClient,
  evaluateAccess,
  fromParam,
  hasAnyRole,
  hasAnyScope,
  resolveResourceId,
  ResourceResolutionError,
  type AuthzChecker,
  type AuthzLogger,
  type AuthzVerifiableSession,
  type CheckOutcome,
  type ErrorBody,
  type RequireAccessOptions,
  type ResourceParamRef,
  type ResourceResolver,
  type ResourceSpec,
} from './authzCore.js';
export {
  parseCookieHeader,
  extractToken,
  extractCredential,
  isCsrfValid,
  isSafeMethod,
  type CredentialSource,
  type ExtractedCredential,
  ACCESS_COOKIE_NAME,
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
} from './cookieHeader.js';
