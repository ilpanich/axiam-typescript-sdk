// Express middleware (D-27, CONTRACT.md §10). Express 4 does not observe the
// promise of an async handler, so a rejection there would hang the request:
// every async handler below goes through `forwardErrors`.

import { logText } from '../core/logText.js';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { AuthzError } from '../core/index.js';
import { assertAudiencePolicy } from '../core/guardPolicy.js';
import { misconfiguredBody, recordMisconfiguration } from './misconfigured.js';
import { ValidationError } from '../management/errors.js';
import {
  assertAuthzClient,
  authzDeniedBody as authzDeniedBodyShared,
  authzUnavailableBody,
  evaluateAccess,
  ACCESS_DENIED_MESSAGE,
  hasAnyRole,
  hasAnyScope,
  invalidRequestBody,
  missingAuthBody,
  resolveResourceId,
  ResourceResolutionError,
  type AuthzVerifiableSession,
  type RequireAccessOptions,
  type ResourceSpec,
} from './authzCore.js';
import {
  CSRF_HEADER_NAME,
  extractCredential,
  isCsrfValid,
  isSafeMethod,
  parseCookieHeader,
} from './cookieHeader.js';
import {
  challengeFor401,
  challengeFor403,
  isMetadataDocumentRequest,
  mcpGuardChallenges,
} from './mcpCore.js';
import {
  beginOidcLogin,
  completeOidcLogin,
  encodeRedirectLocation,
  oidcBindingClearCookie,
  oidcBindingCookieName,
  type OidcLoginOptions,
  type OidcLoginOutcome,
} from './oidcLoginCore.js';
import { certificateProofFromSocket } from './peerCertificate.js';
import { authenticateRequest, type AxiamIdentity, type VerifiableSession } from './verifyCore.js';

/** An Express `Request` augmented with the AXIAM identity that `axiamMiddleware` injects after §10 verification. */
export interface AxiamRequest extends Request {
  /** The authenticated identity, present once `axiamMiddleware` (or `requireAuth`) has run; absent on an unauthenticated request. */
  axiamUser?: AxiamIdentity;
}

interface ErrorBody {
  error: string;
  message: string;
}

function missingCredentialsBody(): ErrorBody {
  return { error: 'authentication_failed', message: 'missing authentication credentials' };
}

function invalidTokenBody(message: string): ErrorBody {
  return { error: 'authentication_failed', message };
}

function authzDeniedBody(message: string): ErrorBody {
  return { error: 'authorization_denied', message };
}

function csrfDeniedBody(): ErrorBody {
  return { error: 'authorization_denied', message: 'csrf validation failed' };
}

/**
 * §3 rule 2: the method on the wire decides. A method override (`method-override`'s `_method`,
 * `X-HTTP-Method-Override`) rewrites `req.method` and keeps the sent one in `originalMethod`;
 * both have to be safe for the CSRF check to be skipped.
 */
function isSafeRequest(req: Request & { originalMethod?: string }): boolean {
  return isSafeMethod(req.method) && isSafeMethod(req.originalMethod ?? req.method);
}

/**
 * Hand what an async handler throws to `next`. A thrown value that is not an object is wrapped:
 * `next()` with nothing, `'route'` or `'router'` would let the request through.
 */
function forwardErrors(
  handler: (req: Request, res: Response, next: NextFunction) => Promise<void>,
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): Promise<void> =>
    handler(req, res, next).catch((err: unknown) => {
      next(typeof err === 'object' && err !== null ? err : new Error(`request handler threw: ${String(err)}`));
    });
}

/**
 * `axiamMiddleware(session)` — extracts the session (cookie-first, then
 * `Authorization: Bearer` fallback), verifies it locally against the
 * cached JWKS (D-11, no per-request server round-trip on a cache hit),
 * and injects `req.axiamUser` on success. Returns 401 (AuthError) or 403
 * (AuthzError) with a standardized JSON error body on failure.
 *
 * **CSRF (cookie double-submit, CONTRACT.md §3):** when the credential was
 * sourced from the `axiam_access` COOKIE (not the `Authorization` header)
 * and the request method is state-changing (anything other than
 * GET/HEAD/OPTIONS), this middleware additionally requires the
 * `X-CSRF-Token` request header to be present and equal (constant time) to
 * the `axiam_csrf` cookie value, rejecting with 403 on mismatch/absence.
 * Bearer-header requests are CSRF-immune by construction — a cross-site
 * attacker cannot set arbitrary request headers — but a cookie
 * automatically attached by the browser is not, and in any same-site
 * deployment where `axiam_access` reaches this app, the non-`httpOnly`
 * `axiam_csrf` cookie does too. This mirrors, locally, the same
 * double-submit check the AXIAM server performs on its own endpoints (§3).
 */
export function axiamMiddleware(session: VerifiableSession): RequestHandler {
  // §28.5: validated and precomputed at construction, `undefined` when
  // `resourceMetadataUrl` is unset — which is what keeps a guard without §28
  // byte-for-byte identical to one from before §28 existed.
  const challenges = mcpGuardChallenges(session, 'axiamMiddleware');
  // §10.1 "Rule 6 at start-up": throws here, before the first request.
  assertAudiencePolicy(session, 'axiamMiddleware');

  return forwardErrors(async (req, res, next) => {
    // §28.3 rule 2: the metadata document MUST answer without a credential,
    // and this guard is normally mounted globally — so the exemption is here,
    // explicit, and derived from the one path `resourceMetadataUrl` names.
    if (isMetadataDocumentRequest(challenges, req.method, req.originalUrl ?? req.url)) {
      next();
      return;
    }

    const credential = extractCredential(req.headers.cookie, req.headers.authorization);
    if (!credential) {
      // §28.4: no credential is not a bad credential, so the challenge names
      // no error code (RFC 6750 §3).
      if (challenges) res.setHeader('WWW-Authenticate', challenges.noCredential);
      res.status(401).json(missingCredentialsBody());
      return;
    }

    if (credential.source === 'cookie' && !isSafeRequest(req)) {
      const csrfHeader = req.headers[CSRF_HEADER_NAME];
      const csrfValue = Array.isArray(csrfHeader) ? csrfHeader[0] : csrfHeader;
      if (!isCsrfValid(req.headers.cookie, csrfValue)) {
        res.status(403).json(csrfDeniedBody());
        return;
      }
    }

    let identity: Awaited<ReturnType<typeof authenticateRequest>>;
    try {
      // §10.1 rule 9: the one piece of transport evidence this middleware can
      // gather on its own — the peer certificate the TLS layer verified for
      // THIS connection, when Node itself terminated TLS. `req.socket` is
      // `express`'s (Node's) raw socket; `{}` when it is not TLS-shaped or
      // carries no certificate, which is exactly "no evidence" and refuses a
      // cnf-bound token rather than accepting one (see verifyCore.ts).
      const proofs = await certificateProofFromSocket(req.socket);
      identity = await authenticateRequest(session, credential.token, proofs);
    } catch (err) {
      // A guard reconfigured after it was built: a server error, never a 401.
      if (err instanceof ValidationError) {
        recordMisconfiguration(session, err.message);
        res.status(500).json(misconfiguredBody());
        return;
      }
      if (err instanceof AuthzError) {
        // §28.5 rule 5: this 403 is not a `no_grant` scope denial, so it gains
        // no header.
        session.logger?.debug('axiam_sdk.guard', 'access denied', { reason: logText(err.message) });
        res.status(403).json(authzDeniedBody(ACCESS_DENIED_MESSAGE));
        return;
      }
      // §28.4: a credential was presented and rejected. Expired, not yet
      // valid, wrong tenant, wrong audience, bad signature, an unsatisfiable
      // `cnf`, a revoked `sid` — all of them are `invalid_token`,
      // indistinguishably. Every distinction a 401 draws for an
      // unauthenticated stranger is an oracle.
      if (challenges) res.setHeader('WWW-Authenticate', challenges.invalidToken);
      // The reason is for the application's log, not for whoever sent the token.
      session.logger?.debug('axiam_sdk.guard', 'token refused', {
        reason: logText(err instanceof Error ? err.message : 'unknown'),
      });
      res.status(401).json(invalidTokenBody('invalid or expired token'));
      return;
    }
    // Outside the `try`: what the application throws is its own error, not a refused token.
    (req as AxiamRequest).axiamUser = identity;
    next();
  });
}

/**
 * `requireAuth(session)` (CONTRACT.md §11.1) — the canonical §11 name for
 * the same §10 guard `axiamMiddleware` already provides, for mounting
 * per-route (`router.get('/x', requireAuth(session), handler)`) rather than
 * globally via `app.use(axiamMiddleware(session))`. Pure sugar: it performs
 * no verification of its own beyond what `axiamMiddleware` already does.
 */
export function requireAuth(session: VerifiableSession): RequestHandler {
  return axiamMiddleware(session);
}

/**
 * `requireAccess(session, action, resource, opts?)` (CONTRACT.md §11) — a
 * per-route authorization guard layered strictly on top of the §10 guard.
 *
 * Throws synchronously (at route-setup time, not per-request) if
 * `session.authzClient` is not configured. Requires `req.axiamUser` to
 * already be set (by `axiamMiddleware`/`requireAuth` mounted earlier in the
 * chain) — this helper never extracts or verifies a token itself (§11.2.1),
 * so responds 401 immediately when it is absent.
 *
 * `resource` is resolved per §11.2.3's precedence: a literal string, a
 * {@link fromParam} route-parameter reference, or a `(req) => string`
 * resolver. `subjectId` on the wire is always the *authenticated request's*
 * user id (§11.2.2), never the SDK client's own service-account identity.
 * Error mapping (§11.2.5): 401 unauthenticated, 403 denied, 400 unresolvable
 * resource, 503 `authz_unavailable` on any transport/unexpected failure
 * (fail closed — never a silent allow).
 */
export function requireAccess(
  session: AuthzVerifiableSession,
  action: string,
  resource: ResourceSpec<Request>,
  opts?: RequireAccessOptions,
): RequestHandler {
  const checker = assertAuthzClient(session);
  // §28.5 rule 5's challenge is built here, from this route's own `scope`
  // argument, so a scope outside RFC 6750's syntax fails at route setup rather
  // than on the first denial.
  const challenges = mcpGuardChallenges(session, 'requireAccess', opts?.scope);

  return forwardErrors(async (req, res, next) => {
    const axiamUser = (req as AxiamRequest).axiamUser;
    if (!axiamUser) {
      if (challenges) {
        res.setHeader(
          'WWW-Authenticate',
          challengeFor401(challenges, req.headers.cookie, req.headers.authorization),
        );
      }
      res.status(401).json(missingAuthBody());
      return;
    }

    let resourceId: string;
    try {
      resourceId = resolveResourceId(req, resource, (r) => r.params as Record<string, string | undefined>);
    } catch (err) {
      const message = err instanceof ResourceResolutionError ? err.message : 'invalid resource';
      res.status(400).json(invalidRequestBody(message));
      return;
    }

    const outcome = await evaluateAccess(
      checker,
      action,
      resourceId,
      axiamUser.userId,
      opts?.scope,
      opts?.umaChallenge,
      axiamUser.permissions,
    );
    if (outcome.kind === 'denied') {
      opts?.logger?.debug('axiam_sdk.authz', 'access denied', {
        action,
        resourceId: logText(resourceId),
        reason: outcome.reason,
      });
      // §20.3's UMA challenge wins where both apply: it is per-route opt-in and
      // carries a live ticket for the exact authority just refused, where
      // §28.5 rule 5's is the generic "ask for this scope" hint. Only one
      // `WWW-Authenticate` value is emitted either way.
      const challenge = outcome.challenge ?? challengeFor403(challenges, outcome.reasonCode);
      if (challenge) {
        // §20.3 / §28.5 rule 5: tell the caller where to obtain authority.
        // Additive — the body is the unchanged §11.2.5 shape, so a client that
        // speaks neither sees exactly the 403 it saw before. In particular
        // `insufficient_scope` appears only in the header: the body is still
        // `authorization_denied`.
        res.setHeader('WWW-Authenticate', challenge);
      }
      res.status(403).json(authzDeniedBodyShared(outcome.message));
      return;
    }
    if (outcome.kind === 'unavailable') {
      opts?.logger?.debug('axiam_sdk.authz', 'authz check unavailable', {
        action,
        resourceId: logText(resourceId),
        reason: outcome.reason,
      });
      res.status(503).json(authzUnavailableBody(outcome.message));
      return;
    }
    next();
  });
}

/**
 * `requireRole(session, ...roles)` (CONTRACT.md §11.1, MAY; §11.2 rule 11) —
 * a local (no server round-trip) check that the verified token's **`roles`
 * claim** (`req.axiamUser.roles`) contains at least one of `roles`, by exact,
 * case-sensitive equality. Cheaper but coarser than `requireAccess`; NOT a
 * substitute for a resource-level check.
 *
 * **Request the `roles` scope (contract 1.68).** The server puts a `roles`
 * claim — the subject's global role names in the tenant — in an access token
 * only when the client requested, and is registered for, the `roles` scope.
 * Without it the token has no `roles` claim and every `requireRole` answers
 * 403: the check fails closed and never reads `scope`. Through 1.3.x this
 * helper matched OAuth2 scopes (N15); a route that relied on that should use
 * {@link requireScope}. The claim is a snapshot taken when the token was
 * minted (stale for at most one access-token lifetime); `requireAccess`
 * evaluates live and stays the authoritative check.
 *
 * `session` is taken first for signature parity with
 * `requireAuth`/`requireAccess` (every §11 helper does). The role check itself
 * reads nothing from it; §28.5 is the only thing that does, so that this
 * guard's own 401 carries the same challenge every other 401 does.
 */
export function requireRole(session: VerifiableSession, ...roles: string[]): RequestHandler {
  // The one thing this guard does read off the session: §28.5 rule 4 puts the
  // challenge on every 401 the guard emits, and this guard emits one.
  const challenges = mcpGuardChallenges(session, 'requireRole');

  return (req: Request, res: Response, next: NextFunction): void => {
    const axiamUser = (req as AxiamRequest).axiamUser;
    if (!axiamUser) {
      if (challenges) {
        res.setHeader(
          'WWW-Authenticate',
          challengeFor401(challenges, req.headers.cookie, req.headers.authorization),
        );
      }
      res.status(401).json(missingAuthBody());
      return;
    }
    if (axiamUser.permissions || !hasAnyRole(axiamUser.roles, roles)) {
      // §28.5 rule 5: a role failure is not a scope failure — no header.
      res.status(403).json(authzDeniedBodyShared('missing required role'));
      return;
    }
    next();
  };
}

/**
 * `requireScope(session, ...scopes)` (CONTRACT.md §11.1, contract 1.68; §11.2
 * rule 11 (d)) — a local (no server round-trip) check that the verified
 * token's `scope` claim (`req.axiamUser.scopes`) contains at least one of
 * `scopes`, each compared as a whole entry by exact, case-sensitive equality.
 * A route that needs several stacks the helper. 401 when no identity is
 * present (mount `axiamMiddleware`/`requireAuth` first), 403 on failure and
 * when the token has no `scope` claim. A scope says what the *client* was
 * granted, not what the user holds — use {@link requireRole} or
 * `requireAccess` for that.
 */
export function requireScope(session: VerifiableSession, ...scopes: string[]): RequestHandler {
  const challenges = mcpGuardChallenges(session, 'requireScope');

  return (req: Request, res: Response, next: NextFunction): void => {
    const axiamUser = (req as AxiamRequest).axiamUser;
    if (!axiamUser) {
      if (challenges) {
        res.setHeader(
          'WWW-Authenticate',
          challengeFor401(challenges, req.headers.cookie, req.headers.authorization),
        );
      }
      res.status(401).json(missingAuthBody());
      return;
    }
    if (axiamUser.permissions || !hasAnyScope(axiamUser.scopes, scopes)) {
      res.status(403).json(authzDeniedBodyShared('missing required scope'));
      return;
    }
    next();
  };
}

// ---------------------------------------------------------------------------
// "Login with AXIAM" route handlers (CONTRACT.md §12)
// ---------------------------------------------------------------------------

/** Apply an {@link OidcLoginOutcome} to an Express response. */
function sendOidcOutcome(res: Response, outcome: OidcLoginOutcome): void {
  // §12.8 rule 1: the binding cookie is set by the login and cleared by every
  // callback response; the core decides the value, the adapter only sends it.
  if (outcome.setCookie !== undefined) {
    res.append('Set-Cookie', outcome.setCookie);
  }
  if (outcome.kind === 'redirect') {
    // Encoded here by the rules of docs/login-glue-binding.md Decision 7; the
    // framework helper's own encoding then finds nothing left to change.
    res.redirect(encodeRedirectLocation(outcome.url));
    return;
  }
  if (outcome.kind === 'json') {
    res.status(200).json(outcome.body);
    return;
  }
  res.status(outcome.status).json(outcome.body);
}

/**
 * `oidcLoginHandlers(options)` (CONTRACT.md §12) — the two Express route
 * handlers an application needs for "Login with AXIAM": a `login` handler that
 * redirects the browser to AXIAM's authorization endpoint, and a `callback`
 * handler that consumes the returned `state`, exchanges the code, and
 * validates the ID token.
 *
 * @remarks
 * Both handlers are thin adapters over {@link beginOidcLogin} /
 * {@link completeOidcLogin}, which the Fastify variant
 * (`oidcLoginPlugin`) also uses — so the two frameworks cannot drift on flow
 * semantics or error mapping.
 *
 * **Browser binding (CONTRACT.md §12.8, contract 1.68).** The `login` handler
 * sets the `__Host-axiam_oidc_bind` cookie (`axiam_oidc_bind` on a plain-HTTP
 * loopback `redirectUri`) and the `callback` handler completes the sign-in only
 * for a request presenting that same cookie, so a callback link replayed into
 * another browser — login CSRF — answers the uniform 401 without exchanging the
 * code or calling `onSuccess`. Every callback response clears the cookie. Two
 * sign-ins started at once in one browser: the later one wins and the earlier
 * callback is refused. The routes must be served over HTTPS (or plain HTTP on
 * loopback in development) for the browser to keep the cookie.
 *
 * The `login` handler reads an optional `?returnTo=` query parameter and
 * stores it with the login state **only when it is a same-origin relative
 * path** (one leading `/`, not `//` or `/\`, no backslash or control
 * character); the callback checks it again before redirecting. Anything else —
 * an absolute URL, a scheme-relative `//host` — is dropped, and the callback
 * falls back to `successRedirect` or the JSON summary. Widen the rule, for
 * example to an allowlist of your other origins, with `allowReturnTo`.
 *
 * Establishing your application's own session is the `onSuccess` hook's job:
 * the SDK validates the login and hands you the token set, the consumed entry
 * and the Express `Request` that completed it, but what a session means (a
 * signed cookie, a database row, a JWT of your own) is your decision.
 *
 * @example
 * ```ts
 * const store = new MemoryOidcStateStore();
 * const oidc = createOidcClient(session, { clientId, clientSecret });
 * const { login, callback } = oidcLoginHandlers({
 *   client: oidc,
 *   store,
 *   redirectUri: 'https://app.example.com/auth/callback',
 *   scope: 'openid profile email',
 *   onSuccess: (tokens, _entry, req) => { myAppSession.establish(req, tokens.idClaims!.sub); },
 * });
 *
 * app.get('/auth/login', login);
 * app.get('/auth/callback', callback);
 * ```
 */
export function oidcLoginHandlers(options: OidcLoginOptions<Request>): {
  /** `GET` handler that redirects the browser to the AXIAM authorization endpoint. */
  login: RequestHandler;
  /** `GET` handler for the redirect URI: consumes `state`, exchanges `code`, validates the ID token. */
  callback: RequestHandler;
} {
  const login = forwardErrors(async (req, res) => {
    const returnTo = typeof req.query.returnTo === 'string' ? req.query.returnTo : undefined;
    sendOidcOutcome(res, await beginOidcLogin(options, returnTo));
  });

  // §12.8 rule 1 (b): the callback reads the one name the login set.
  const bindingCookieName = oidcBindingCookieName(options.redirectUri);

  const callback = forwardErrors(async (req, res) => {
    let outcome: OidcLoginOutcome;
    try {
      const query = req.query as Record<string, unknown>;
      const bindingCookie = parseCookieHeader(req.headers.cookie)[bindingCookieName];
      outcome = await completeOidcLogin(
        options,
        {
          ...(typeof query.state === 'string' ? { state: query.state } : {}),
          ...(typeof query.code === 'string' ? { code: query.code } : {}),
          ...(typeof query.error === 'string' ? { error: query.error } : {}),
          ...(typeof query.error_description === 'string'
            ? { error_description: query.error_description }
            : {}),
        },
        { request: req, ...(bindingCookie !== undefined ? { bindingCookie } : {}) },
      );
    } catch (err) {
      // §12.8 rule 1 (d), "and any other error": the store or onSuccess threw.
      // The error response Express builds from `next(err)` keeps this header,
      // and the application's error handler still receives the error itself.
      if (!res.headersSent) {
        res.append('Set-Cookie', oidcBindingClearCookie(options.redirectUri));
      }
      throw err;
    }
    sendOidcOutcome(res, outcome);
  });

  return { login, callback };
}
