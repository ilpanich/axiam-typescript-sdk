// AxiamError taxonomy (CONTRACT.md §2, D-16).
//
// Three concrete TOP-LEVEL error types: AuthError, AuthzError, NetworkError,
// all extending the abstract AxiamError base. §2 additionally permits
// language-idiomatic SUB-TYPES of those three (they never replace them):
// this module ships one, `OAuthProtocolError extends AuthError`, mandated by
// §12.3 rule 3 for `OAuth2ErrorResponse` bodies returned by `/oauth2/*`.
// `instanceof AuthError` therefore still matches every authentication
// failure, including OAuth2 protocol errors — that backward compatibility is
// what makes contract 1.4 additive rather than breaking.
//
// No error message or field may embed a raw token string, client secret, or
// code verifier (D-16, §12.3 rule 3). The prototype chain is fixed up
// manually in each constructor so `instanceof` works reliably across the
// transpiled CJS+ESM outputs (a well-known TS-to-ES5/ES2022-target caveat
// when extending built-ins like Error).

import { entryClass } from './entryClass.js';
import type { Sensitive } from './sensitive.js';

/**
 * Base class of every error this SDK throws (CONTRACT.md §2).
 *
 * Catch this to handle any AXIAM failure uniformly; catch one of the three
 * concrete subclasses — {@link AuthError}, {@link AuthzError},
 * {@link NetworkError} — to distinguish authentication, authorization and
 * transport failures.
 */
export abstract class AxiamError extends Error {
  protected constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
entryClass(AxiamError, 'AxiamError');

/**
 * Authentication failure (CONTRACT.md §2): wrong credentials, an expired
 * session, a failed MFA challenge, a `401` on refresh, or a failed ID-token
 * validation.
 */
export class AuthError extends AxiamError {
  /**
   * Optional stable, machine-readable reason code for the failure.
   *
   * Populated by the CONTRACT.md §12.4 ID-token validation checklist with
   * one of the seven codes §12.3 rule 3 enumerates (see
   * {@link IdTokenFailureReason}); `undefined` for every other `AuthError`.
   * It is a *code*, never free text, so callers can branch on it without
   * parsing `message`.
   */
  readonly reason?: string;
  /**
   * The `reason_code` of a `401`, as the server spelled it, or `undefined`
   * (contract 1.75: `link_offer_invalid`, §38 rule 18).
   */
  readonly reasonCode?: string;

  constructor(message: string, reason?: string, reasonCode?: string) {
    super(message);
    this.name = 'AuthError';
    this.reason = reason;
    this.reasonCode = reasonCode;
    Object.setPrototypeOf(this, AuthError.prototype);
  }
}
entryClass(AuthError, 'AuthError');

/**
 * The seven stable reason codes CONTRACT.md §12.3 rule 3 defines for
 * ID-token validation failures, one per §12.4 rule. Surfaced on
 * {@link AuthError.reason}.
 */
export type IdTokenFailureReason =
  | 'invalid_alg'
  | 'unknown_kid'
  | 'invalid_signature'
  | 'invalid_issuer'
  | 'invalid_audience'
  | 'token_expired'
  | 'nonce_mismatch'
  | 'id_token_missing';

/**
 * An RFC 6749 protocol error returned by an `/oauth2/*` endpoint as an
 * `OAuth2ErrorResponse` body (CONTRACT.md §2 sub-type table, §12.3 rule 3).
 *
 * @remarks
 * A **sub-type of {@link AuthError}**, not a replacement for it: existing
 * `catch (e) { if (e instanceof AuthError) … }` code keeps working unchanged.
 * Raised for a `400` from `POST /oauth2/token` (e.g. `invalid_grant`) and for
 * a `401` from `POST /oauth2/introspect` / `POST /oauth2/revoke` (client
 * authentication failed) — neither of which may collapse into the generic
 * §2 `400 → NetworkError` / `401 → AuthError` rows.
 *
 * `message` is always exactly `"<error>: <error_description>"`, built from
 * the two wire fields, which are also exposed individually.
 *
 * @example
 * ```ts
 * try {
 *   await oidc.oidcExchange({ code, codeVerifier, nonce, redirectUri });
 * } catch (err) {
 *   if (err instanceof OAuthProtocolError && err.error === 'invalid_grant') {
 *     // the authorization code was replayed, expired, or bound to another client
 *   }
 * }
 * ```
 */
export class OAuthProtocolError extends AuthError {
  /** The RFC 6749 `error` code (e.g. `"invalid_grant"`, `"invalid_client"`, `"unsupported_grant_type"`). */
  readonly error: string;
  /**
   * The server's human-readable `error_description`. Never contains token
   * material. Empty when the server sent none: RFC 6749 §5.2 makes the member
   * OPTIONAL, and §2 (contract 1.53, §28.12.3) dispatches on `error` alone.
   */
  readonly errorDescription: string;
  /**
   * The server's `Retry-After` in milliseconds, when this error is a `429` that carried one in
   * delta-seconds form (contract 1.65 §37.3, C165-17). Absent otherwise; an HTTP-date is not read.
   * Additive: honour it before retrying a rate-limited native sign-in or CIBA call.
   */
  readonly retryAfterMs?: number;

  constructor(error: string, errorDescription: string = '', retryAfterMs?: number) {
    // `"<error>: <error_description>"`, or just `"<error>"` when the server
    // sent no description — never a dangling `": "`.
    super(errorDescription ? `${error}: ${errorDescription}` : error);
    this.name = 'OAuthProtocolError';
    this.error = error;
    this.errorDescription = errorDescription;
    if (retryAfterMs !== undefined) this.retryAfterMs = retryAfterMs;
    Object.setPrototypeOf(this, OAuthProtocolError.prototype);
  }
}
entryClass(OAuthProtocolError, 'OAuthProtocolError');

/** What an error body may say beside its status, for {@link AuthzError}. */
export interface AuthzErrorDetails {
  /** The body's `error`. */
  error?: string;
  /** The body's `reason_code`. */
  reasonCode?: string;
  /** The body's `message`. */
  serverMessage?: string;
  /** The body's `link_offer`. */
  linkOffer?: Sensitive<string>;
}

/**
 * Authorization failure (CONTRACT.md §2): the caller is authenticated but
 * lacks permission for the requested operation (`403`, or `409` for a
 * resource-level denial).
 */
export class AuthzError extends AxiamError {
  /** The denied action, when the server reported it. */
  readonly action?: string;
  /** The resource the denied action targeted, when the server reported it. */
  readonly resourceId?: string;
  /**
   * The body's `error` code, such as `step_up_required`, `step_up_unavailable`,
   * `conflict` or `not_found`. `undefined` when the body is not a JSON object
   * with that member, for example an answer of a gateway.
   */
  readonly error?: string;
  /**
   * The body's `reason_code`, as the server spelled it, or `undefined`. The
   * vocabulary is **open**: branch on the values you know, never on `message`.
   * One of them is `managed_by_provider` (§38 rule 19): a provider manages the
   * account, and only an administrator changes its links.
   */
  readonly reasonCode?: string;
  /** The body's `message` alone, a text for the person. */
  readonly serverMessage?: string;
  /**
   * The offer to link the provider to an existing account, on the `409` of a
   * first provider sign-in (contract 1.75, §38 rule 17). Pass it to
   * `AxiamClient.getProviderLinkOffer`; the SDK does nothing with it itself.
   */
  readonly linkOffer?: Sensitive<string>;

  constructor(message: string, action?: string, resourceId?: string, details: AuthzErrorDetails = {}) {
    super(message);
    this.name = 'AuthzError';
    this.action = action;
    this.resourceId = resourceId;
    this.error = details.error;
    this.reasonCode = details.reasonCode;
    this.serverMessage = details.serverMessage;
    this.linkOffer = details.linkOffer;
    Object.setPrototypeOf(this, AuthzError.prototype);
  }
}
entryClass(AuthzError, 'AuthzError');

/**
 * A change on the caller's own account needs a proof of a second factor (contract 1.77, §2): `403`
 * with `error` `step_up_required` and `reason_code` `second_factor`. The sign-in is kept and
 * nothing was spent: ask the person, then repeat the call with a `SecondFactorProof` **and** the
 * first proof.
 */
export class SecondFactorRequired extends AuthzError {
  constructor(message: string, action?: string, resourceId?: string, details: AuthzErrorDetails = {}) {
    super(message, action, resourceId, details);
    this.name = 'SecondFactorRequired';
    Object.setPrototypeOf(this, SecondFactorRequired.prototype);
  }
}
entryClass(SecondFactorRequired, 'SecondFactorRequired');

/**
 * Transport-level failure (CONTRACT.md §2): connection refused, timeout, TLS
 * or DNS error, a malformed request (`400`), rate limiting (`429`), or a `5xx`
 * server error.
 */
export class NetworkError extends AxiamError {
  /**
   * What is safe to keep of the underlying transport error: its name, message,
   * code and status, and the response's status, body and allow-listed headers
   * (§2, X-3). Never the request — its body or its headers — which may carry a
   * write-only secret (contract 1.59 R-18).
   */
  readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = 'NetworkError';
    this.cause = cause;
    Object.setPrototypeOf(this, NetworkError.prototype);
  }
}
entryClass(NetworkError, 'NetworkError');
