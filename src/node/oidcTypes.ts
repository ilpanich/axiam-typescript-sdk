// Public types for the OIDC / SSO relying-party helpers (CONTRACT.md §12.1).
//
// Naming convention used throughout — deliberate, and worth copying verbatim
// into the other SDKs so the eight implementations stay legible as one family:
//
//   * Types that ARE a protocol document keep their wire spelling in
//     snake_case: `OidcConfiguration` (the OIDC Discovery 1.0 metadata
//     document) and `IdTokenClaims` (JWT claims). A caller cross-references
//     these field names against OIDC Core / RFC 8414, so renaming them would
//     be a lossy translation. `AxiamClaims` in node/jwks.ts already sets this
//     precedent.
//   * Types that are an SDK-shaped RESULT use the repo's camelCase public-API
//     convention (as `LoginResult` does): `OidcTokenSet`, `IntrospectionResult`,
//     `AuthorizationRequest`, `SsoStartResult`, `SsoCompleteResult`. These are
//     not verbatim wire objects — they carry `Sensitive<T>`-wrapped fields and
//     derived data (`idClaims`) that the wire body does not have.
//
// The five §12.5 secret fields — `access_token`, `refresh_token`, `id_token`,
// `client_secret`, `code_verifier` — are `Sensitive<string>` wherever they
// appear below. `state` and `nonce` are NOT secrets (§12.3 rule 2) and are
// plain strings.

import type { CnfClaim } from './jwks.js';
import type { Sensitive } from '../core/index.js';
import type { IdTokenClaims } from './oidcIdToken.js';

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/**
 * RFC 8705 §5 `mtls_endpoint_aliases` — the seven endpoints re-based on the
 * host that performs the mutual-TLS handshake (wire schema
 * `MtlsEndpointAliases`, contract 1.40; the seventh, CIBA's
 * `backchannel_authentication_endpoint`, contract 1.58).
 *
 * @remarks
 * A TLS listener decides whether to request a client certificate during the
 * handshake, before it has seen any HTTP, so "ask for a certificate on
 * `/oauth2/token` but not on `/oauth2/authorize`" is not something one listener
 * can do. A deployment wanting both runs two, and this object is how the second
 * one is named.
 *
 * Only these seven are ever aliased. `authorization_endpoint` and
 * `end_session_endpoint` are front-channel and `jwks_uri` is public, so
 * CONTRACT.md §21.3 rule 2 forbids synthesising an alias for any of them —
 * sending a browser to an mTLS host raises a native certificate-chooser dialog
 * most users cannot answer. `issuer` is not aliased either, and §10.1 rule 3
 * still compares `iss` against it by exact string.
 *
 * Every member is optional even though the server's schema marks them
 * required. AXIAM builds them from one path through a shared macro and so
 * always publishes the complete set, but RFC 8705 §5 permits an OP to alias
 * fewer, and the shape of this member must never be why a client stops
 * working — the same principle rule 2 point 1 states for the object as a
 * whole, one level in. An absent entry falls back to the top-level endpoint of
 * the same name, exactly as an absent object does.
 */
export interface MtlsEndpointAliases {
  /** The mTLS token endpoint — RFC 8705 §2 client authentication and §3 the mint of a certificate-bound token. */
  token_endpoint?: string;
  /** The mTLS userinfo endpoint — OIDC Core §5.3, reached with an access token that may carry `cnf`. */
  userinfo_endpoint?: string;
  /** The mTLS revocation endpoint — RFC 7009 §2.1, which authenticates the client. */
  revocation_endpoint?: string;
  /** The mTLS introspection endpoint — RFC 7662 §2.1, which authenticates the caller. */
  introspection_endpoint?: string;
  /** The mTLS device authorization endpoint — RFC 8628 §3.1, which authenticates the client. */
  device_authorization_endpoint?: string;
  /** The mTLS pushed authorization request endpoint — RFC 9126 §2, which authenticates the client. */
  pushed_authorization_request_endpoint?: string;
  /**
   * The mTLS CIBA backchannel authentication endpoint — CIBA Core §7, which
   * authenticates the client (contract 1.58, §21.3.1: the **seventh** alias;
   * a `tls_client_auth` CIBA client has no other way to present its
   * certificate on a two-listener deployment).
   */
  backchannel_authentication_endpoint?: string;
}

/**
 * The OIDC Discovery 1.0 metadata document served by
 * `GET /.well-known/openid-configuration` (wire schema
 * `OidcDiscoveryDocument`). Every field is required by the server's schema.
 *
 * @remarks
 * `issuer` is the **authoritative** issuer for ID-token validation
 * (CONTRACT.md §12.4 rule 3). It may legitimately differ from the client's
 * `baseUrl` when AXIAM runs behind a proxy, so this SDK never rejects a
 * document on an issuer/base-URL mismatch (§12.3 rule 6). Likewise `jwks_uri`
 * is read from here rather than hardcoded.
 */
export interface OidcConfiguration {
  /** The authorization server's issuer identifier — the value an ID token's `iss` claim must equal exactly. */
  issuer: string;
  /** The authorization endpoint `oidcBegin` builds its redirect URL from. */
  authorization_endpoint: string;
  /** The token endpoint used by `oidcExchange`, `oidcRefresh` and `loginClientCredentials`. */
  token_endpoint: string;
  /** The userinfo endpoint. Advertised by the server but deliberately NOT called by any SDK (§12.3 rule 5). */
  userinfo_endpoint: string;
  /** URI of the JWKS document whose keys verify ID-token signatures (§12.4 rule 2). */
  jwks_uri: string;
  /** The RFC 7009 revocation endpoint used by `revoke`. */
  revocation_endpoint: string;
  /** The RFC 7662 introspection endpoint used by `introspect`. */
  introspection_endpoint: string;
  /** OAuth2 `response_type` values the server supports. */
  response_types_supported: string[];
  /** Subject identifier types the server supports. */
  subject_types_supported: string[];
  /** ID-token signing algorithms the server advertises. Informational only: §12.4 rule 1 pins verification to `EdDSA` regardless of what appears here. */
  id_token_signing_alg_values_supported: string[];
  /** Scopes the server supports. */
  scopes_supported: string[];
  /** Client-authentication methods the token endpoint supports (`client_secret_post`, §12.1 note 3). */
  token_endpoint_auth_methods_supported: string[];
  /** Claims the server may include in an ID token. */
  claims_supported: string[];
  /** Grant types the token endpoint supports. */
  grant_types_supported: string[];
  /**
   * RFC 8628 device authorization endpoint, used by `deviceAuthorize` (§14.1).
   *
   * Optional because a server that does not implement the device grant does
   * not advertise it, and because this document may come from a non-AXIAM OP.
   * Its absence is an error at call time, never a cue to build the URL by
   * concatenation.
   */
  device_authorization_endpoint?: string;
  /**
   * OIDC RP-Initiated Logout 1.0 `end_session_endpoint`, used by `logoutUrl`
   * (§12.7.2 rule 1).
   *
   * Optional for the same reason, and the rule is stricter here: §12.7.2
   * rule 1 forbids synthesising this URL from the issuer. Code that
   * concatenates works against AXIAM and breaks against every other OP the
   * same application is pointed at.
   */
  end_session_endpoint?: string;
  /**
   * RFC 9126 pushed authorization request endpoint, used by `oidcPar` (§26.1).
   *
   * Optional for the same reason as the two above, and with the same rule: its
   * absence is an error at call time, never a cue to build `<issuer>/oauth2/par`
   * by concatenation.
   */
  pushed_authorization_request_endpoint?: string;
  /**
   * RFC 7636 §4.3 / RFC 8414 §2 — the PKCE code-challenge methods the
   * authorization endpoint accepts. AXIAM publishes `["S256"]` and only
   * `["S256"]` (contract 1.42, §21.5).
   *
   * Informational only: this SDK implements S256 and nothing else, so it
   * neither negotiates against this list nor falls back to `plain` — `plain`
   * is not implemented anywhere here.
   *
   * **Optional even though the server's schema marks it required**, and the
   * reason is the same one §21.5 gives: *RFC 8414 defines no default for this
   * member, so its absence does not mean `S256`*. This struct must still parse
   * a document from a non-AXIAM OP that omits it, exactly as it does for every
   * other member modelled optional here.
   */
  code_challenge_methods_supported?: string[];
  /**
   * RFC 8414 §2 — the JWS algorithms the token endpoint accepts on a
   * `private_key_jwt` client assertion. AXIAM publishes
   * `["PS256", "ES256", "EdDSA"]` (contract 1.42, §21.5).
   *
   * Informational only, and optional for the same reason as
   * {@link OidcConfiguration.code_challenge_methods_supported}: RFC 8414
   * defines no default, so absence is not a statement about what the OP
   * accepts.
   */
  token_endpoint_auth_signing_alg_values_supported?: string[];
  /**
   * RFC 8414 §2 — the client-authentication methods the revocation endpoint
   * accepts; AXIAM publishes the token endpoint's list (contract 1.60,
   * §21.5).
   *
   * Informational only, and optional: a server before 1.0.0 omits all four
   * revocation and introspection members, and RFC 8414 then reads this one
   * as `client_secret_basic` alone. Neither changes how `revoke`
   * authenticates — it keeps the method this client was configured with
   * (§12.1 rules 3 and 4).
   */
  revocation_endpoint_auth_methods_supported?: string[];
  /**
   * RFC 8414 §2 — the client-authentication methods the introspection
   * endpoint accepts; AXIAM publishes the token endpoint's list without
   * `none`, since introspection refuses a public client (contract 1.60,
   * §21.5). Informational and optional, as above.
   */
  introspection_endpoint_auth_methods_supported?: string[];
  /**
   * RFC 8414 §2 — the JWS algorithms a `private_key_jwt` assertion at the
   * revocation endpoint may use; equal to
   * {@link OidcConfiguration.token_endpoint_auth_signing_alg_values_supported}
   * on AXIAM (contract 1.60, §21.5). Informational and optional.
   */
  revocation_endpoint_auth_signing_alg_values_supported?: string[];
  /**
   * RFC 8414 §2 — the JWS algorithms a `private_key_jwt` assertion at the
   * introspection endpoint may use (contract 1.60, §21.5). Informational and
   * optional.
   */
  introspection_endpoint_auth_signing_alg_values_supported?: string[];
  /**
   * CIBA Core §4 — the backchannel authentication endpoint `cibaInitiate`
   * posts to (contract 1.58, §21.5, §33.1). Optional: its absence means the
   * server does not support CIBA, and is an error at call time, never a cue
   * to build `<issuer>/oauth2/bc-authorize` by concatenation.
   */
  backchannel_authentication_endpoint?: string;
  /**
   * CIBA Core §4 — the token delivery modes the server offers. AXIAM
   * publishes `["poll", "ping"]`. A statement about the server: which mode a
   * given client holds is its registration's answer.
   */
  backchannel_token_delivery_modes_supported?: string[];
  /** CIBA Core §4 — AXIAM publishes `false`, and this SDK never sends a `user_code` (§33.3 rule 3). */
  backchannel_user_code_parameter_supported?: boolean;
  /** CIBA Core §4 — the algorithms a signed authentication request may use: `["PS256", "ES256", "EdDSA"]` (§33.2). */
  backchannel_authentication_request_signing_alg_values_supported?: string[];
  /** Whether the OP sends back-channel logout tokens. */
  backchannel_logout_supported?: boolean;
  /** Whether those logout tokens carry `sid`. AXIAM always sends it. */
  backchannel_logout_session_supported?: boolean;
  /**
   * RFC 8705 §5 endpoint aliases for a deployment that terminates mutual TLS
   * on a host other than the issuer's own (contract 1.40, §21.3 rule 2).
   *
   * Optional, and **absence means "no separate host", not "mTLS unsupported"**:
   * a deployment running `client_auth = optional` on a single listener serves
   * both populations at the conventional endpoints and correctly publishes
   * nothing here. A client that treats absence as an error refuses the most
   * common mTLS topology AXIAM ships. The server omits the key rather than
   * serialising `null`.
   */
  mtls_endpoint_aliases?: MtlsEndpointAliases;
}

// ---------------------------------------------------------------------------
// oidcBegin
// ---------------------------------------------------------------------------

/**
 * The result of `oidcBegin` — everything the caller needs to start an
 * authorization-code + PKCE login (CONTRACT.md §12.1).
 *
 * @remarks
 * **The caller owns this state** (§12.3 rule 1). The SDK stores nothing: it
 * keeps no copy of `state`, `nonce` or `codeVerifier` in process-global state
 * or any implicit cache. Persist all three in your own HTTP session (or in an
 * {@link OidcStateStore}), redirect the browser to {@link url}, and pass
 * `nonce` + `codeVerifier` back into `oidcExchange` when the code arrives.
 */
export interface AuthorizationRequest {
  /** The fully-built authorization URL to redirect the browser to. */
  url: string;
  /** CSPRNG CSRF value (≥128 bits, base64url unpadded) to compare against the `state` the IdP returns. Not a secret (§12.3 rule 2). */
  state: string;
  /** CSPRNG replay-protection value (≥128 bits) that must equal the ID token's `nonce` claim. Not a secret (§12.3 rule 2). */
  nonce: string;
  /** The PKCE verifier, secret for its whole lifetime (§12.5). Pass it back into `oidcExchange`. */
  codeVerifier: Sensitive<string>;
}

/**
 * Arguments to `oidcPar` (CONTRACT.md §26.1).
 *
 * The parameters come from an {@link AuthorizationRequest} that `oidcBegin`
 * already produced — §26.2 rule 1 forbids a second generator for `state`,
 * `nonce` and PKCE, and the `codeVerifier` the caller must keep for
 * `oidcExchange` is the one `oidcBegin` gave them.
 */
export interface OidcParParams {
  /** The request `oidcBegin` returned. Its `url` is replaced by {@link PushedAuthorizationRequest.authorizationUrl}. */
  request: AuthorizationRequest;
  /** The relying party's redirect URI — the same value that will be sent at `oidcExchange` (§26.2 rule 6). */
  redirectUri: string;
  /** Requested scope. `openid` is added when absent, exactly as `oidcBegin` does. */
  scope?: string | string[];
  /** The discovery document, for the `authorization_endpoint`. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
  /** Tenant UUID override for the mandatory `?tenant_id=` query parameter (§12.1 note 2). */
  tenantId?: string;
  /**
   * RFC 9449 §10.1 `dpop_jkt` — the base64url SHA-256 JWK thumbprint of the
   * key the client will use for DPoP proofs on the eventual token request.
   * Sent in the pushed form **only when set**; omitted entirely otherwise
   * (§12.1: an absent optional field is absent, never empty).
   *
   * @remarks
   * **The caller supplies this value; the SDK does not derive it.** This SDK
   * implements the resource-server half of DPoP — §21.7.2 proof
   * *verification* — and ships no proof generator, so it holds no DPoP key to
   * take a thumbprint of. A client that does generate proofs computes the
   * thumbprint from its own public JWK and passes it here;
   * `jwkThumbprintS256` (exported from the node entry point) is there for
   * exactly that and produces the RFC 7638 value this parameter wants.
   *
   * Why it is worth pushing at all: without it the authorization code is bound
   * to a DPoP key only at the token request, so an attacker who steals the code
   * can redeem it with a key of their own. RFC 9449 §10 binds the code to the
   * key at authorization time instead, which is the point of pushing the
   * request over the back channel in the first place.
   */
  dpopJkt?: string;
  /**
   * The provider hint to push (contract 1.65, §26.2 rule 8): the same optional
   * `idpHint` {@link OidcBeginParams.idpHint} takes, validated the same way.
   * When set, the pushed form carries `axiam_idp_hint` exactly once; it is
   * absent otherwise. It rides the pushed body only — the authorization URL
   * built from the `request_uri` stays exactly `client_id` and `request_uri`.
   *
   * @remarks
   * When this is unset, the `axiam_idp_hint` that the `oidcBegin` URL
   * ({@link OidcParParams.request}) carries is pushed instead (D-N36); when
   * both are set, this argument wins and the URL's hint is not pushed.
   */
  idpHint?: string;
}

/**
 * The result of a pushed authorization request (CONTRACT.md §26.1).
 *
 * The server answered `201` — RFC 9126 §2.2 specifies Created, and a success
 * predicate written `status === 200` would treat every successful push as a
 * failure.
 */
export interface PushedAuthorizationRequest {
  /**
   * The authorization URL to redirect the browser to.
   *
   * Carries **exactly** `client_id` and `request_uri` and nothing else: the
   * server refuses a request that mixes a `request_uri` with inline
   * authorization parameters rather than merging them, because merging is
   * where parameter confusion lives (§26.2 rule 2).
   */
  authorizationUrl: string;
  /** The opaque, single-use handle. Wrapped per §26.5 — it is a bearer handle to a formed authorization request. */
  requestUri: Sensitive<string>;
  /** Seconds until `requestUri` expires. Not advisory (§26.2 rule 3). */
  expiresIn: number;
  /** The `state` from the pushed request, to compare against what the IdP returns. */
  state: string;
  /** The `nonce` from the pushed request, to compare against the ID token's claim. */
  nonce: string;
  /** The PKCE verifier to pass into `oidcExchange` — the same one `oidcBegin` produced. */
  codeVerifier: Sensitive<string>;
}

/** Arguments to `oidcBegin` (pure local computation — no network I/O). */
export interface OidcBeginParams {
  /** The discovery document, as returned by `oidcDiscover`. `authorization_endpoint` is taken from it and never hardcoded (§12.1 rule 5). */
  configuration: OidcConfiguration;
  /** The relying party's redirect URI, echoed back into `oidcExchange` unchanged. */
  redirectUri: string;
  /** Requested scope, as a string or an array. `openid` is added automatically when absent (§12.1 rule 4). Defaults to `openid`. */
  scope?: string | string[];
  /**
   * Extra authorization-request parameters (e.g. `prompt`, `login_hint`,
   * `ui_locales`). §12.1 rule 5 allows caller-supplied additions but forbids
   * the SDK from adding any of its own beyond the mandated eight, so
   * attempting to override one of those eight throws.
   */
  extraParams?: Record<string, string>;
  /**
   * Which sign-in provider to send the browser to (contract 1.65, §12.1
   * "`idp_hint`"): a provider's UUID, its `provider_slug` or a branded kind
   * name (`google`, `apple`, …). Emitted as the single query parameter
   * `axiam_idp_hint` — the ninth parameter of §12.1 rule 5 — and only when set.
   *
   * @remarks
   * Validated for emptiness and length only: an empty string or one longer
   * than 256 UTF-8 bytes throws a `ValidationError` and no URL is built. It is
   * never trimmed, case-folded, parsed as a UUID or looked up. An unresolvable
   * hint is ignored by the server, so there is nothing to handle on that
   * outcome. When set it replaces any `axiam_idp_hint` in `extraParams`
   * (emitted exactly once). There is no `kc_idp_hint` alias.
   */
  idpHint?: string;
}

// ---------------------------------------------------------------------------
// Token sets
// ---------------------------------------------------------------------------

/**
 * A token set returned by the OAuth2 token endpoint (wire schema
 * `TokenResponse`), returned by `oidcExchange`, `oidcRefresh` and
 * `loginClientCredentials`.
 *
 * @remarks
 * `accessToken`, `refreshToken` and `idToken` are {@link Sensitive} (§12.5):
 * `toString()`, `JSON.stringify()` and `console.log`/`util.inspect` all
 * redact them to `[SENSITIVE]`, and the raw value is reachable only through
 * the documented-`@internal` `expose()` accessor.
 *
 * `idClaims` is present exactly when `idToken` is, and holds the
 * **already-validated** claim set (§12.4) — validation happens before this
 * object is ever constructed, so an `OidcTokenSet` in your hands is never
 * partially trusted (§12.4 rule 7).
 */
export interface OidcTokenSet {
  /** The OAuth2 access token (§12.5 secret). */
  accessToken: Sensitive<string>;
  /** The token type the server issued (`Bearer`). */
  tokenType: string;
  /** Access-token lifetime in seconds from the time of the response. */
  expiresIn: number;
  /**
   * Granted scope, when the server narrowed or echoed it.
   *
   * On an `oidcRefresh` result this is the **refresh response's** scope and the
   * token's scope from then on — never the original grant's. The server
   * intersects a grant with the client's current registration at every
   * refresh, so it may be narrower (and carry no ID token once `openid` is
   * gone), permanently for that grant (contract 1.60, §12.1).
   */
  scope?: string;
  /** The refresh token, when the grant issued one (§12.5 secret). */
  refreshToken?: Sensitive<string>;
  /** The raw ID token, when the grant issued one (§12.5 secret). */
  idToken?: Sensitive<string>;
  /** The validated ID-token claims — present exactly when {@link idToken} is (§12.1, §12.4). */
  idClaims?: IdTokenClaims;
}

/** Arguments to `oidcExchange` (`grant_type=authorization_code`). */
export interface OidcExchangeParams {
  /** The authorization code the IdP redirected back with. */
  code: string;
  /** The verifier from the matching {@link AuthorizationRequest}. Accepts the `Sensitive` wrapper or a bare string (e.g. rehydrated from your own session store). */
  codeVerifier: Sensitive<string> | string;
  /** The same `redirect_uri` that was sent on the authorization request. */
  redirectUri: string;
  /** The `nonce` from the matching {@link AuthorizationRequest}. MANDATORY — §12.4 rule 6 is not optional for this grant. */
  nonce: string;
  /** Tenant UUID for the token endpoint's required `tenant_id` query parameter. Defaults to the client's configured `tenantId` when it was built in UUID form (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document, to avoid re-reading the (cached) one. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
}

/** Arguments to `oidcRefresh` (`grant_type=refresh_token`). */
export interface OidcRefreshParams {
  /** The refresh token to redeem. Accepts the `Sensitive` wrapper or a bare string. */
  refreshToken: Sensitive<string> | string;
  /** Optional narrowed scope to request. Omitted from the form body when absent. */
  scope?: string;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
}

/** Arguments to `loginClientCredentials` (`grant_type=client_credentials`). */
export interface LoginClientCredentialsParams {
  /** Optional scope to request. This grant requests no `openid` scope and the response carries no `id_token` (§12.1). */
  scope?: string;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
  /**
   * Adopt the returned `access_token` as this client's bearer credential for
   * subsequent REST calls on the same session — the §12.1
   * "`login_client_credentials` as a credential source" allowance (a **MAY**,
   * hence opt-in and `false` by default).
   *
   * When `true` the token is held behind {@link Sensitive} inside a request
   * interceptor closure and emitted as `Authorization: Bearer …`; it is never
   * written to `axios.defaults`, a public property, or the cookie jar, so it
   * stays unreachable through any public getter (§12.3 rule 2).
   */
  adoptAsCredential?: boolean;
}

// ---------------------------------------------------------------------------
// Introspection / revocation
// ---------------------------------------------------------------------------

/** Arguments to `introspect` (RFC 7662). Requires confidential-client credentials (§12.1 note 4). */
export interface IntrospectParams {
  /** The token to introspect. Accepts the `Sensitive` wrapper or a bare string. */
  token: Sensitive<string> | string;
  /** Optional RFC 7662 `token_type_hint` (`access_token` / `refresh_token`). */
  tokenTypeHint?: string;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
}

/** Arguments to `revoke` (RFC 7009). Requires confidential-client credentials (§12.1 note 4). */
export interface RevokeParams {
  /** The token to revoke. Accepts the `Sensitive` wrapper or a bare string. */
  token: Sensitive<string> | string;
  /** Optional RFC 7009 `token_type_hint`. */
  tokenTypeHint?: string;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
}

/**
 * The RFC 7662 introspection result (wire schema `IntrospectionResponse`).
 * Only `active` is guaranteed; the server omits the metadata fields for an
 * inactive token.
 */
export interface IntrospectionResult {
  /** Whether the token is currently active. */
  active: boolean;
  /**
   * The key or certificate the token is bound to. Present, even with no member, means it is not a
   * bearer token: check it with `verifyTokenBinding` before you act on an `active` answer.
   */
  cnf?: CnfClaim;
  /** Who the token is for (RFC 7662 §2.2). */
  aud?: string;
  /** UMA permissions, present only for an RPT. */
  permissions?: RptPermission[];
  /** Subject the token was issued to. */
  sub?: string;
  /** Client the token was issued to. */
  clientId?: string;
  /** Scope granted to the token. */
  scope?: string;
  /** Token type (`Bearer`). */
  tokenType?: string;
  /** Expiry time, epoch seconds. */
  exp?: number;
  /** Issued-at time, epoch seconds. */
  iat?: number;
}

// ---------------------------------------------------------------------------
// Federation SSO (upstream IdP)
// ---------------------------------------------------------------------------

/** Arguments to `ssoStart` (`POST /api/v1/auth/federation/oidc/start`). */
export interface SsoStartParams {
  /** UUID of the server-side federation configuration identifying the upstream IdP. */
  federationConfigId: string;
  /** Post-login destination, stored server-side and echoed back by `ssoComplete`. */
  redirectUri: string;
  /** Tenant UUID. One tenant form (`tenantId` or `tenantSlug`) is required; defaults to the client's configuration (§5.1). */
  tenantId?: string;
  /** Tenant slug. Alternative to {@link tenantId}. */
  tenantSlug?: string;
  /** Organization UUID. One org form (`orgId` or `orgSlug`) is required; defaults to the client's configuration (§5.1). */
  orgId?: string;
  /** Organization slug. Alternative to {@link orgId}. */
  orgSlug?: string;
}

/**
 * The result of `ssoStart` (wire schema `OidcStartResponse`).
 *
 * @remarks
 * There is deliberately **no nonce**: on the federation path the nonce never
 * leaves the server (§12.1 note 7). Round-trip {@link state} into
 * `ssoComplete` unmodified — the server stores it single-use with a 10-minute
 * TTL and recovers the whole login context from it.
 */
export interface SsoStartResult {
  /** The upstream IdP authorization URL to redirect the browser to. */
  authorizeUrl: string;
  /** Single-use CSRF state to round-trip back into `ssoComplete` unmodified. */
  state: string;
  /** Remaining TTL of the server-side state row, in seconds (600 = 10 min). */
  expiresInSecs: number;
}

/** Arguments to `ssoComplete` (`POST /api/v1/auth/federation/oidc/callback`). */
export interface SsoCompleteParams {
  /** The `state` value the IdP redirected back with — must be the one `ssoStart` returned. */
  state: string;
  /** The authorization code the IdP redirected back with. */
  code: string;
  /** The id of the provider whose callback address the browser came back to (§12.1 rule 12e). */
  callbackConfigId?: string;
  /** The `iss` parameter of that return, as it came (RFC 9207). */
  iss?: string;
}

/**
 * The result of `ssoComplete` (wire schema `SsoLoginSuccessResponse`).
 *
 * @remarks
 * Carries **no token material** — the session arrives as `Set-Cookie`, so the
 * §4 cookie jar is what actually captures it (§12.1 note 6). Use a Node
 * session (`createNodeSession`) or the session is silently lost.
 */
export interface SsoCompleteResult {
  /** The provisioned/linked user's UUID. */
  userId: string;
  /** The established session's UUID. */
  sessionId: string;
  /** Session/access-token lifetime in seconds. */
  expiresIn: number;
  /** The post-login destination that was stored during `ssoStart`. */
  redirectUri: string;
}

// ---------------------------------------------------------------------------
// Public "Sign in with X" login providers (contract 1.38)
// ---------------------------------------------------------------------------

/**
 * `protocol` value selecting `ssoStart` (CONTRACT.md §12.1 note 10).
 */
export const PROTOCOL_OIDC_CONNECT = 'OidcConnect';

/** `protocol` value selecting `ssoStartOauth2` (§12.1 note 10). */
export const PROTOCOL_OAUTH2 = 'OAuth2';

/**
 * `protocol` value selecting the SAML login endpoint, which is **not** a §12
 * vocabulary operation (§12.1 note 10).
 */
export const PROTOCOL_SAML = 'Saml';

/**
 * The query parameter the server delivers a handoff code in, on the SPA's own
 * callback URL (CONTRACT.md §12.1 note 12).
 */
export const HANDOFF_QUERY_PARAM = 'axiam_handoff';

/**
 * How long a handoff code is valid, in seconds (§12.1 note 12).
 *
 * @remarks
 * It exists to survive one redirect. Redeem it immediately, once.
 */
export const HANDOFF_CODE_TTL_SECS = 60;

/**
 * One sign-in button (wire schema `PublicFederationProvider`).
 *
 * @remarks
 * This is an **unauthenticated** response and carries only what a button
 * needs. There is no `client_id`, no `metadata_url`, no endpoint URL and no
 * secret — absent by construction rather than filtered out — and §12.1 note 9
 * forbids an SDK from expecting one.
 */
export interface FederationProvider {
  /**
   * Config id, to be echoed back to the matching start operation.
   *
   * Pass it through unmodified: inheritance is resolved server-side (§12.1
   * note 13) and this id is how the server is told what resolution produced.
   */
  id: string;
  /**
   * Which provider this is, for the button's branding — `google`, `github`,
   * `generic_oidc`, … **Not** what selects the start operation; see
   * {@link protocol}.
   */
  providerKind: string;
  /** The operator's display name for the provider. */
  displayName: string;
  /**
   * `OidcConnect`, `Saml` or `OAuth2` — the value that selects which start
   * operation to call (§12.1 note 10). Compare against
   * {@link PROTOCOL_OIDC_CONNECT}, {@link PROTOCOL_OAUTH2} and
   * {@link PROTOCOL_SAML}.
   *
   * Kept as the wire string rather than narrowed to a union the SDK enforces:
   * the server owns this vocabulary, and a value added server-side must not
   * become a parse failure for the whole list.
   *
   * An `OAuth2` provider issues **no ID token** — the server authenticates by
   * calling a configured userinfo endpoint, so there is no signature, no
   * `nonce` and no `aud` (§12.1 note 11). A surface rendering these buttons
   * SHOULD make that distinction visible rather than presenting the two as
   * equivalent.
   */
  protocol: string;
  /**
   * Whether AXIAM ships this provider's own sign-in mark, which its button
   * must then use. `false` for the generic kinds, whose buttons read "Sign in
   * with `displayName`" and use {@link buttonIcon} where one was uploaded.
   */
  hasBundledMark: boolean;
  /**
   * `true` when the provider is inherited from the organization rather than
   * configured on this tenant (§12.1 note 13). Informational — it is not
   * needed to sign in, and nothing in this SDK computes it.
   */
  inherited: boolean;
  /**
   * The operator's uploaded button icon as a bounded raster `data:` URL.
   *
   * `undefined` for most providers: present only for generic ones whose
   * operator uploaded a mark.
   */
  buttonIcon?: string;
}

/**
 * The result of `ssoProviders` (wire schema
 * `PublicFederationProvidersResponse`).
 *
 * @remarks
 * An **empty** {@link providers} is a normal success, never an error (§12.1
 * note 9).
 */
export interface FederationProviderList {
  /** The providers to offer, in a stable server-defined order. */
  providers: FederationProvider[];
}

/**
 * Arguments to `ssoProviders` (`GET /api/v1/auth/federation/providers`).
 *
 * @remarks
 * Every field is optional and all four travel as **query** parameters — this
 * is a `GET` with no body (§12.1). Unset forms fall back to the session's own
 * configuration (§5.1); when neither the arguments nor the session supply a
 * workspace the request is still sent, and still answers `200` with an empty
 * list.
 */
export interface SsoProvidersParams {
  /** Organization UUID. Alternative to {@link orgSlug}. */
  orgId?: string;
  /** Organization slug, as typed on a login page. */
  orgSlug?: string;
  /** Tenant UUID. Alternative to {@link tenantSlug}. */
  tenantId?: string;
  /** Tenant slug. Omitted or blank means the organization's own scope. */
  tenantSlug?: string;
}

/**
 * Arguments to `ssoStartOauth2` (`POST /api/v1/auth/federation/oauth2/start`).
 *
 * @remarks
 * Deliberately identical in shape to {@link SsoStartParams}, because the wire
 * schemas are: `OAuth2StartRequest` and `OidcStartRequest` differ in name
 * only. There is **no** PKCE field, and there must not be — the verifier is
 * generated and held server-side (§12.1 note 11).
 */
export interface SsoStartOauth2Params {
  /** UUID of the federation configuration, from {@link FederationProvider.id}. */
  federationConfigId: string;
  /**
   * The SPA callback route. Sent to the provider verbatim, so it must match
   * what is registered there byte for byte.
   */
  redirectUri: string;
  /** Tenant UUID; defaults to the session's configuration (§5.1). */
  tenantId?: string;
  /** Tenant slug. Alternative to {@link tenantId}. */
  tenantSlug?: string;
  /** Organization UUID; defaults to the session's configuration (§5.1). */
  orgId?: string;
  /** Organization slug. Alternative to {@link orgId}. */
  orgSlug?: string;
}

/**
 * Arguments to `ssoCompleteOauth2`
 * (`POST /api/v1/auth/federation/oauth2/callback`).
 */
export interface SsoCompleteOauth2Params {
  /** The `state` the provider redirected back with — the one `ssoStartOauth2` returned, unmodified. */
  state: string;
  /** The authorization code the provider redirected back with. */
  code: string;
  /** The id of the provider whose callback address the browser came back to (§12.1 rule 12e). */
  callbackConfigId?: string;
  /** The `iss` parameter of that return, as it came (RFC 9207). */
  iss?: string;
}

/**
 * Arguments to `ssoCompleteHandoff` (`POST /api/v1/auth/federation/handoff`).
 */
export interface SsoCompleteHandoffParams {
  /**
   * The single-use code read from the {@link HANDOFF_QUERY_PARAM} query
   * parameter on the SPA's callback URL.
   *
   * Valid for {@link HANDOFF_CODE_TTL_SECS} seconds and redeemable **once**.
   */
  code: string;
}

// ---------------------------------------------------------------------------
// Wire types (snake_case, mirror the server schemas verbatim)
// ---------------------------------------------------------------------------

/** 200 body of `POST /oauth2/token` (wire schema `TokenResponse`). */
export interface TokenResponseWire {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope?: string | null;
  refresh_token?: string | null;
  id_token?: string | null;
}

/** 200 body of `POST /oauth2/introspect` (wire schema `IntrospectionResponse`). */
export interface IntrospectionResponseWire {
  active: boolean;
  sub?: string | null;
  client_id?: string | null;
  scope?: string | null;
  token_type?: string | null;
  exp?: number | null;
  iat?: number | null;
  cnf?: CnfClaim | null;
  aud?: string | null;
  permissions?: Array<{ resource_id: string; resource_scopes: string[]; exp: number }> | null;
}

/** 200 body of `POST /api/v1/auth/federation/oidc/start` (wire schema `OidcStartResponse`). */
export interface OidcStartResponseWire {
  authorize_url: string;
  state: string;
  expires_in_secs: number;
}

/** 200 body of `POST /api/v1/auth/federation/oidc/callback` (wire schema `SsoLoginSuccessResponse`). */
export interface SsoLoginSuccessResponseWire {
  user_id: string;
  session_id: string;
  expires_in: number;
  redirect_uri: string;
}

/** One item of `GET /api/v1/auth/federation/providers` (wire schema `PublicFederationProvider`). */
export interface PublicFederationProviderWire {
  id: string;
  provider_kind: string;
  display_name: string;
  protocol: string;
  has_bundled_mark: boolean;
  inherited: boolean;
  button_icon?: string | null;
}

/** 200 body of `GET /api/v1/auth/federation/providers` (wire schema `PublicFederationProvidersResponse`). */
export interface PublicFederationProvidersResponseWire {
  providers: PublicFederationProviderWire[];
}

/**
 * 200 body of `POST /api/v1/auth/federation/oauth2/start` (wire schema
 * `OAuth2StartResponse`).
 *
 * @remarks
 * The PKCE verifier is **not** here and never will be: it stays server-side in
 * the login-state row, for the same reason the OIDC `nonce` does (§12.1
 * note 11).
 */
export interface OAuth2StartResponseWire {
  authorize_url: string;
  state: string;
  expires_in_secs: number;
}

// ---------------------------------------------------------------------------
// §14 Device Authorization Grant (RFC 8628)
// ---------------------------------------------------------------------------

/** Arguments to `deviceAuthorize` (CONTRACT.md §14.1). */
export interface DeviceAuthorizeParams {
  /** Scopes to request, as a string or array. */
  scope?: string | string[];
  /** Tenant UUID for the mandatory `tenant_id` query parameter (§12.1 note 2). */
  tenantId?: string;
  /** A pre-fetched discovery document; fetched via `oidcDiscover` when absent. */
  configuration?: OidcConfiguration;
}

/**
 * The `DeviceAuthorizationResponse` — what the device shows its user, plus the
 * `device_code` it polls with.
 *
 * @remarks
 * `deviceCode` is {@link Sensitive} (§14.5): a bearer credential for the
 * lifetime of the grant. `userCode` deliberately is **not** — it exists to be
 * read aloud and typed by a human, and wrapping it would defeat the one thing
 * it is for. Neither may be logged; displaying `userCode` is the caller's job.
 */
export interface DeviceAuthorization {
  /** The device's polling credential (§14.5 secret). */
  deviceCode: Sensitive<string>;
  /** The short code the human types into the verification page. */
  userCode: string;
  /** Where the human goes to enter {@link DeviceAuthorization.userCode}. */
  verificationUri: string;
  /**
   * The verification URI with the user code already embedded, when the server
   * sent one — prefer it when the device can render a QR code.
   *
   * Never synthesised by concatenation when absent (§14.3): its format is the
   * server's to choose.
   */
  verificationUriComplete?: string;
  /** Seconds until the grant expires. Polling stops here (§14.2 rule 4). */
  expiresIn: number;
  /** Seconds between polls, from the response, defaulted to 5 s when omitted. */
  interval: number;
}

/** Arguments to `devicePoll` (CONTRACT.md §14.1). */
export interface DevicePollParams {
  /** The `deviceCode` from {@link DeviceAuthorization}. */
  deviceCode: Sensitive<string> | string;
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
}

/** Arguments to `deviceLogin` (CONTRACT.md §14.3). */
export interface DeviceLoginParams {
  /** Scopes to request. */
  scope?: string | string[];
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
  /**
   * Called with the {@link DeviceAuthorization} **before the first poll**
   * (§14.3 rule 2), so the caller can display the code. The SDK never prints
   * it: what the device does with it is the application's decision.
   */
  onUserCode: (authorization: DeviceAuthorization) => void | Promise<void>;
  /**
   * The clock the polling loop waits on and measures the `expires_in` deadline
   * against (§14.2 rule 4); defaults to `Date.now` and `setTimeout`. Injectable
   * so the schedule is testable without sleeping.
   */
  clock?: CibaClock;
}

/** 200 body of `POST /oauth2/device_authorization`. */
export interface DeviceAuthorizationResponseWire {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string | null;
  expires_in: number;
  interval?: number | null;
}

/**
 * **201** body of `POST /oauth2/par` (CONTRACT.md §26.1).
 *
 * RFC 9126 §2.2 specifies Created, not OK — a success predicate written
 * `status === 200` treats every successful push as a failure.
 */
export interface PushedAuthorizationResponseWire {
  request_uri: string;
  expires_in: number;
}

// ---------------------------------------------------------------------------
// §15 Token Exchange (RFC 8693)
// ---------------------------------------------------------------------------

/**
 * Arguments to `tokenExchange` (CONTRACT.md §15.1).
 *
 * @remarks
 * `subjectToken` is the only required field; everything else is optional and
 * **named**, because four optional strings in positional order is a bug
 * waiting to be written (§15.1).
 */
export interface TokenExchangeParams {
  /** The token being exchanged (§15.5 secret). */
  subjectToken: Sensitive<string> | string;
  /**
   * What kind of token `subjectToken` is. **Required** (§15.1).
   *
   * @remarks
   * There is no default. A defaulted type would be the SDK choosing which kind
   * of credential you are holding, which is exactly what §15.7 forbids — so
   * TypeScript refuses the call at compile time instead.
   *
   * Pass `ACCESS_TOKEN_TYPE` for the same-domain exchange of §15.1, or
   * `JWT_TOKEN_TYPE` for a trusted external issuer's JWT (§15.7).
   *
   * The SDK never reads `subjectToken` to decide this value (§15.7). Which
   * kind of token you hold is something only you know; AXIAM refuses refresh
   * and ID token types by name, and the SDK will not retry a refusal as a
   * different type.
   */
  subjectTokenType: string;
  /**
   * The acting party, when this is a **delegation** (§15.2 rule 1).
   *
   * Its absence selects **impersonation** — a different operation with
   * different risk. The SDK never fills this in for you.
   *
   * It must have been issued to the exchanging client (§15.2 rule 9, contract
   * 1.60): the usual actor is **the same client's own `client_credentials`
   * token** — `(await oidc.loginClientCredentials()).accessToken`. A token
   * issued to another client, a console sign-in or a service account is
   * answered `invalid_request` ("actor_token was not issued to the exchanging
   * client"), which is surfaced unchanged and never retried or dropped.
   */
  actorToken?: Sensitive<string> | string;
  /** Scopes to request. Omitted from the body when absent. */
  scopes?: string[];
  /** The service the issued token is for. */
  audience?: string;
  /** RFC 8707 synonym of `audience`; the server refuses the pair when they disagree. */
  resource?: string;
  /**
   * The end user's address as your backend saw it: one IPv4 or IPv6 address, without a port. Sent as
   * `axiam_client_ip`, exactly as given; left out when absent. The server records it, marked as
   * unverified, in its audit and reactor events and decides nothing on it (§15.2 rule 11). The SDK
   * never reads it from a request header and never logs it. AXIAM before 1.8.0 ignores it.
   */
  clientIp?: string;
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
}

/**
 * The result of an exchange (wire schema `TokenExchangeResponse`).
 *
 * @remarks
 * **There is no `refreshToken` field, and that is deliberate** (§15.2 rule 4).
 * RFC 8693 issues none, so the type cannot represent one: an application that
 * wants a fresh exchanged token re-runs the exchange. This result also never
 * enters the §9 single-flight refresh guard — there is nothing to refresh.
 */
export interface ExchangedToken {
  /** The issued token (§15.5 secret). */
  accessToken: Sensitive<string>;
  /**
   * What the server actually issued. Mandatory in RFC 8693 §2.2.1 and
   * surfaced rather than dropped (§15.2 rule 6), so a client that asked for
   * one type and got another can tell.
   */
  issuedTokenType: string;
  /** The token type (`Bearer`). */
  tokenType: string;
  /** Lifetime in seconds — never longer than the subject token's remaining life. */
  expiresIn: number;
  /**
   * **The granted scope, which may be narrower than requested** even on
   * success (§15.2 rule 7). Read it rather than assuming the request was
   * honoured verbatim.
   */
  scope?: string;
}

/** 200 body of a token-exchange `POST /oauth2/token`. */
export interface TokenExchangeResponseWire {
  access_token: string;
  issued_token_type: string;
  token_type: string;
  expires_in: number;
  scope?: string | null;
}

// ---------------------------------------------------------------------------
// §12.7 Logout helpers
// ---------------------------------------------------------------------------

/** Arguments to `logoutUrl` (CONTRACT.md §12.7.2). */
export interface LogoutUrlParams {
  /**
   * A previously-issued ID token, placed in `id_token_hint` — the only
   * *authenticated* statement of which session is being ended.
   */
  idToken: Sensitive<string> | string;
  /**
   * Where the OP should send the browser afterwards. Honoured only on exact
   * match against the client's registered allow-list — a server-side check the
   * SDK deliberately does not duplicate (§12.7.2 rule 3).
   */
  postLogoutRedirectUri?: string;
  /**
   * An opaque value echoed back on the redirect. Generated and checked by the
   * caller (§12.7.2 rule 2), never by the SDK.
   */
  state?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
}

/**
 * What a verified logout token names (§12.7.3).
 *
 * @remarks
 * Deliberately **not** a bare boolean: the RP has to know *which* session to
 * end, and a verifier that only says "valid" would force the caller to
 * re-parse the token themselves, with none of the checks this type is proof
 * of.
 */
export interface VerifiedLogoutToken {
  /**
   * The session that ended. **When present, end only this session** — falling
   * back to "every session for `sub`" is over-reach the AXIAM server itself
   * refuses to make.
   */
  sid?: string;
  /** The subject whose session ended. */
  sub?: string;
  /**
   * Replay identifier.
   *
   * **The RP dedups on this, not the SDK.** Back-channel delivery is
   * at-least-once with retry, so a valid token legitimately arrives twice; the
   * SDK has no durable store and an in-memory guard would silently drop a real
   * second logout after a restart. Surfaced, never consumed.
   */
  jti: string;
}

// ---------------------------------------------------------------------------
// §20 UMA 2.0 — Protection API and ticket grant
// ---------------------------------------------------------------------------

/**
 * A UMA resource set — an AXIAM resource seen through the Protection API
 * (CONTRACT.md §20.1).
 *
 * `_id` is **the AXIAM resource id**, not a parallel identifier: the same UUID
 * is directly usable as the `resourceId` of a later {@link RequestedPermission},
 * and as the resource id anywhere else in this SDK.
 */
export interface ResourceSet {
  /** Assigned by the server on registration; absent on the way in. */
  id?: string;
  /** Human-readable name, shown in the admin UI. */
  name: string;
  /**
   * Free-form resource type. Defaults server-side to `uma_resource` when
   * omitted, so a resource server that leaves it out does not produce a row
   * that sorts oddly next to hand-made ones.
   */
  type?: string;
  /**
   * The scope names a resource server may ask for on this resource.
   *
   * **Replaced wholesale by an update, never merged** (§20.2 rule 8). This SDK
   * does not read the current scopes and fold them into an update payload as a
   * convenience — doing so would make removing a scope impossible through it.
   */
  resourceScopes?: string[];
}

/** One `(resource, scopes)` pair a resource server requires (§20.1). */
export interface RequestedPermission {
  /** The AXIAM resource id — the same UUID the Protection API returned as `_id`. */
  resourceId: string;
  /**
   * Scope names, each of which the resource must already declare. Matched
   * exactly: no prefix or wildcard semantics in either direction.
   */
  resourceScopes: string[];
}

/**
 * One entry of an RPT's `permissions` claim.
 *
 * **A record of a decision already made, not a live authorization answer**
 * (§20.2 rule 7). These are the pairs the engine allowed when the RPT was
 * minted; a grant revoked afterwards does not empty a live RPT. Do not cache
 * them beyond the token's own expiry — which is why that expiry is short.
 */
export interface RptPermission {
  /** The resource the permission is for. */
  resourceId: string;
  /** The scopes granted on it. */
  resourceScopes: string[];
  /** Absolute expiry, seconds since the epoch. */
  exp: number;
}

/**
 * A Requesting Party Token (§20.1).
 *
 * **There is no `refreshToken` field, and that is deliberate** (§20.2 rule 5).
 * The grant issues none, so an RPT cannot outlive the ticket that authorised
 * it; an application that wants a fresh one re-runs the grant. This result
 * never enters the §9 single-flight refresh guard — there is nothing to refresh.
 */
export interface RequestingPartyToken {
  /** The RPT itself (§20.6 secret). */
  accessToken: Sensitive<string>;
  /** Always `Bearer`. */
  tokenType: string;
  /** `min(claimToken remaining, server ceiling, 300 s)`. */
  expiresIn: number;
}

/**
 * A parsed `WWW-Authenticate: UMA` challenge (§20.3).
 */
export interface UmaChallenge {
  /** The protection realm the resource server named. */
  realm?: string;
  /**
   * The authorization server the resource server nominates.
   *
   * **Not automatically trusted.** See `umaParseChallenge`.
   */
  asUri?: string;
  /** The ticket to exchange — a bearer credential for its 60-second life. */
  ticket?: Sensitive<string>;
}

/** Arguments to `umaExchangeTicket` (§20.1). */
export interface UmaExchangeTicketParams {
  /** The permission ticket, from `umaRequestTicket` or a parsed challenge. */
  ticket: Sensitive<string> | string;
  /**
   * The requesting party's access token.
   *
   * **Required**, though UMA 2.0 §3.3.1 marks it optional: v1 implements
   * neither incremental authorization nor claims-gathering, so this is the only
   * channel that names a requesting party (§20.2 rule 2).
   */
  claimToken: Sensitive<string> | string;
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
}

/** Wire shape of a resource set (snake_case, as the server sends it). */
export interface ResourceSetWire {
  _id?: string;
  name: string;
  type?: string;
  resource_scopes?: string[];
}

/** Wire shape of the RPT the ticket grant returns. */
export interface RptResponseWire {
  access_token: string;
  token_type: string;
  expires_in: number;
}

// ---------------------------------------------------------------------------
// §33 CIBA — client-initiated backchannel authentication (contract 1.58)
// ---------------------------------------------------------------------------

/**
 * Whom `cibaInitiate` asks AXIAM to authenticate: **exactly one** hint
 * (§33.2). The type makes both, or neither, unwritable; a JavaScript caller
 * that builds one anyway is refused locally with a `ValidationError`.
 * `login_hint_token` is not offered (§33.3 rule 3).
 */
export type CibaUserHint =
  | {
      /** A username, then an e-mail address, within the tenant. Personal data: never logged by the SDK. */
      loginHint: string;
      /** Not with `loginHint`. */
      idTokenHint?: never;
    }
  | {
      /** An ID token this deployment issued to this client; it names the user only. */
      idTokenHint: string;
      /** Not with `idTokenHint`. */
      loginHint?: never;
    };

/**
 * How the client receives the outcome, as it registered (§33.3 rule 1).
 * Poll is the default; push is not offered (the server does not).
 */
export type CibaDelivery =
  | {
      /** The client polls the token endpoint (`cibaAwait`). */
      mode: 'poll';
    }
  | {
      /** AXIAM pings the client's registered notification endpoint, then the client polls once. */
      mode: 'ping';
      /**
       * The bearer AXIAM presents at the ping; keep it to check the ping with
       * `cibaHandlePing`. Required and non-empty (1–1 024 visible ASCII; at least
       * 22 for a `fapi2` client). Never returned by AXIAM.
       */
      clientNotificationToken: Sensitive<string>;
    };

/** The algorithms a signed CIBA request may use (§33.2). */
export type CibaSigningAlg = 'PS256' | 'ES256' | 'EdDSA';

/**
 * Arguments to `cibaInitiate` (§33.2 `CibaInitiateRequest`).
 *
 * Exactly the members set are sent. `bindingMessage` and `loginHint` can be
 * personal data: the SDK never logs them. There is no parameter for
 * `login_hint_token`, `user_code` or `request_uri` — AXIAM refuses each
 * (§33.3 rule 3) — and no channel for any other form parameter.
 */
export type CibaInitiateParams = CibaUserHint & {
  /** Space-separated; must include `openid` (the server checks; the SDK does not pre-validate, §33.3 rule 5). */
  scope: string;
  /** Shown to the user on the approval page — what lets them tell the request they started from an attacker's. Required for a `fapi2` client. */
  bindingMessage?: string;
  /** The requested lifetime in seconds, 30–600 (absent: 300). Sent as a string on the form, as a number inside a signed request. */
  requestedExpiry?: number;
  /** Space-separated authentication context classes. */
  acrValues?: string;
  /** RFC 8707 resource indicator. */
  resource?: string;
  /** Poll (default) or ping, as registered. */
  delivery?: CibaDelivery;
  /**
   * Send the request as one signed JWT (`request`, CIBA Core §7.1.1) —
   * required of a client that registered
   * `backchannel_authentication_request_signing_alg`, refused from one that
   * did not. Build it with `CibaRequestSigner.create`.
   */
  signer?: import('./oidc.js').CibaRequestSigner;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
};

/**
 * `CibaInitiateResponse` (§33.2), plus when it was received.
 *
 * **A successful initiate proves nothing about the user** (§33.3 rule 4):
 * AXIAM answers a hint that names nobody, a locked user and a real one
 * identically. The only signal that a user did not answer is `expired_token`.
 */
export interface CibaInitiateResponse {
  /** The request's id at the token endpoint — a bearer credential for the grant (§33.5). Never parse or length-check it. */
  authReqId: Sensitive<string>;
  /** The request's lifetime in seconds — authoritative (§33.7 rule 4). */
  expiresIn: number;
  /** The minimum seconds between token requests: the response's value, or 5 when it was absent or zero (§33.7 rule 2). */
  interval: number;
  /** When the response was received, in epoch milliseconds; `cibaAwait`'s deadline is this plus `expiresIn`. */
  receivedAt: number;
}

/** Arguments to `cibaPoll`. */
export interface CibaPollParams {
  /** The `auth_req_id` from {@link CibaInitiateResponse} or a ping. */
  authReqId: Sensitive<string>;
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
}

/**
 * The clock `cibaAwait` waits on — injectable so its schedule is testable
 * without sleeping (§33.8 tests 6 and 7).
 */
export interface CibaClock {
  /** The current time, epoch milliseconds. */
  now(): number;
  /** Wait `ms` milliseconds. */
  sleep(ms: number): Promise<void>;
}

/** Arguments to `cibaAwait`. */
export interface CibaAwaitParams {
  /** Tenant UUID for the `tenant_id` query parameter. */
  tenantId?: string;
  /** A pre-fetched discovery document. */
  configuration?: OidcConfiguration;
  /** The clock to wait on; defaults to `Date.now` and `setTimeout`. */
  clock?: CibaClock;
}

/**
 * The request headers `cibaHandlePing` accepts, in whichever shape the HTTP
 * framework hands them over:
 *
 * - Node's `req.rawHeaders` (a flat `[name, value, name, value, …]` array) —
 *   **prefer it**: `req.headers` silently drops a duplicated `Authorization`,
 *   which §33.1 requires refusing;
 * - an iterable of `[name, value]` pairs (a fetch `Headers`, a `Map`);
 * - a header record (`req.headers`), a value possibly an array.
 */
export type CibaPingHeaders =
  | readonly string[]
  | Iterable<readonly [string, string]>
  | Record<string, string | readonly string[] | undefined>;

// ---------------------------------------------------------------------------
// Native sign-in with a provider ID token (CONTRACT.md §37, contract 1.65)
// ---------------------------------------------------------------------------

/** Options of `OidcClient.loginWithProviderIdToken` beyond its three positional inputs (§37.1). */
export interface LoginWithProviderIdTokenOptions {
  /**
   * Scopes to request, sent space-joined as `scope`. Sent **only when named**:
   * an omitted or empty list sends no `scope` field, which the server reads as
   * the empty set — no `openid`, hence no `id_token` in the response. The SDK
   * adds no scope of its own (§37.2 rule 7); pass `openid` to receive
   * `idClaims`.
   */
  scopes?: readonly string[];
  /** An RFC 8707 `resource` indicator. Sent only when set. */
  resource?: string;
  /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). A slug-only client must pass it. */
  tenantId?: string;
  /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
  configuration?: OidcConfiguration;
}

/**
 * The pair {@link nativeNonce} returns (CONTRACT.md §37.4): give `hashed` to
 * the provider's SDK and `raw` to `loginWithProviderIdToken`.
 */
export interface ProviderNonce {
  /**
   * The raw nonce: at least 32 CSPRNG bytes, base64url without padding. A
   * credential (§37.6) — held behind {@link Sensitive}, and to be kept only for
   * the length of the sign-in attempt.
   */
  raw: Sensitive<string>;
  /** `SHA-256(raw)` as 64 lower-case hexadecimal characters; not a secret. */
  hashed: string;
}
