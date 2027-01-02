// AxiamClient — the isomorphic REST + auth core (D-01/D-25).
//
// Constructor validates the required tenant (§5), builds the SharedSession
// (D-13), and installs the CSRF + reactive single-flight refresh
// interceptors (D-05/D-07). REST method implementations (login/verifyMfa/
// refresh/logout/checkAccess/can/batchCheck) are added by Task 2's
// auth.ts/authz.ts, which extend this class's prototype.

import type { SecondFactorProof, StepUpOptions } from './secondFactor.js';
import type { AxiamClientOptions } from '../core/index.js';
import { AuthzError, NetworkError } from '../core/index.js';
import type { DecisionMemo } from '../core/decisionMemo.js';
import type { TelemetryReporter } from '../core/telemetryReporter.js';
import type { RetryOptions } from './retry.js';
import { createSession, SharedSession, type SessionRequestMarks } from './session.js';
import { installInterceptors } from './interceptors.js';
import {
  agentOffersPq,
  negotiatedGroupFor,
  postQuantumKexAvailable,
  type PostQuantumKexAvailability,
} from './pqKex.js';
import * as authMethods from './auth.js';
import type { DeviceToken } from './auth.js';
import * as opaqueMethods from './opaque.js';
import * as authzMethods from './authz.js';
import * as webauthnMethods from './webauthn.js';
import * as accountMethods from './accountLifecycle.js';
import * as linkMethods from './federationLinks.js';
import * as registrationMethods from './clientRegistration.js';
import type { ClientRegistration } from './clientRegistration.js';
import type { AccessCheck, AccessDecision, LoginResult } from './types.js';
import type { Sensitive } from '../core/index.js';
import type {
  WebauthnAuthenticationResponse,
  WebauthnCredential,
  WebauthnRegistrationResponse,
  WebauthnWorkspace,
} from './webauthnTypes.js';

/**
 * The main entry point for the AXIAM TypeScript/JavaScript SDK — an
 * isomorphic (browser + Node) REST client for authentication and
 * authorization against an AXIAM server.
 *
 * @remarks
 * `AxiamClient` implements the SDK's cross-language behavioral contract
 * (see `CONTRACT.md` §1–§10): the canonical `login`/`verifyMfa`/`refresh`/
 * `logout`/`checkAccess`/`can`/`batchCheck` method vocabulary (§1), the
 * three-way `AuthError`/`AuthzError`/`NetworkError` taxonomy (§2), automatic
 * CSRF forwarding (§3), the required tenant context (§5), and a per-instance
 * single-flight refresh guard that de-duplicates concurrent token refreshes
 * (§9).
 *
 * A `tenantSlug` or `tenantId` is mandatory at construction — there is no
 * default tenant, and AXIAM is a multi-tenant system where every
 * authenticated call is scoped by the `X-Tenant-ID` header this client
 * injects on every request (§5). Session tokens never appear as a return
 * value or public property anywhere on this class: they arrive exclusively
 * via `httpOnly` cookies set by the server.
 *
 * @example
 * ```ts
 * const client = new AxiamClient({ baseUrl: 'https://iam.example.com', tenantSlug: 'acme' });
 *
 * const result = await client.login('user@example.com', 'hunter2');
 * if (result.status === 'mfa_required') {
 *   await client.verifyMfa(result.mfaToken, '123456');
 * }
 *
 * const decision = await client.checkAccess({ action: 'read', resourceId: 'document:42' });
 * if (!decision.allowed) {
 *   throw new Error(decision.reason ?? 'access denied');
 * }
 * ```
 */
import { ManifestApi } from '../management/manifest/engine.js';
import type { ManagementNamespaces } from '../management/ops/index.js';
import { managementNamespaces } from '../management/ops/index.js';

/**
 * The §27 management namespaces, merged onto the client.
 *
 * Declaration merging rather than 24 hand-written getters: the namespace set
 * is generated from `management-registry.json`, and a hand-maintained copy of
 * it on this class is the thing §27.8 exists to prevent.
 */
// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface AxiamClient extends ManagementNamespaces {}

export class AxiamClient {
  /** @internal — exposed for auth.ts/authz.ts method implementations and other transports (D-13). */
  readonly session: SharedSession;

  /**
   * CONTRACT.md §5.2 rule 1 (contract 1.51) — the tenant **this handle** acts
   * on. Held here rather than on `session` (which every handle over one login
   * shares): a provisioning task acting on tenant A and another acting on
   * tenant B can share one session without either rewriting the other's
   * header between the moment it decides and the moment it sends. Set only
   * by {@link actingTenant} / {@link AxiamClientOptions.actingTenantId};
   * `undefined` means "send no `X-Axiam-Tenant`", byte-for-byte what every
   * client sent before contract 1.51.
   */
  readonly #actingTenantId: string | undefined;

  #pinnedEpoch: number | undefined;

  /**
   * @param options client configuration (§5/§6).
   * @param session optional pre-built session to adopt instead of the default
   *   browser `SharedSession`. This is the injection point for the Node
   *   persona (SDK-Q05): a Node REST consumer builds a `NodeSession` (cookie
   *   jar + CSRF/refresh token sync) via `createNodeClient`/`createNodeSession`
   *   from the Node-only `axiam-sdk/node` (or `axiam-sdk/grpc`) subpath and it
   *   is adopted here, so httpOnly login/refresh cookies persist. When omitted
   *   the browser `SharedSession` is built by default — the Node modules are
   *   NEVER statically imported from this browser-safe module, so a `/rest`
   *   browser bundle keeps pulling zero Node dependencies (SC#1).
   */
  constructor(options: AxiamClientOptions, session?: SharedSession) {
    this.session = session ?? createSession(options);
    // Guarded (contract 1.51): `actingTenant()`/`clearActingTenant()` build a
    // second `AxiamClient` over this same session (see `#cloneWithActingTenant`
    // below) so that handle's own §5.2 gating and management-namespace getters
    // are wired correctly by this same constructor — installing the CSRF/
    // refresh interceptors a second time on one shared axios instance would
    // double-run both on every request the second handle makes.
    if (!this.session.interceptorsInstalled) {
      installInterceptors(this.session.axios, this.session);
      this.session.interceptorsInstalled = true;
    }
    // §5.2 rule 1: the value is a Uuid-shaped string, checked client-side —
    // the server silently ignores a value that does not parse and answers for
    // the caller's own tenant, so a helper that forwarded a non-UUID would
    // report success about the wrong tenant. The builder/construction form
    // cannot gate on organizationLevel: it precedes the login that would
    // reveal it (§5.2 rule 1's gating note), so only the shape is checked
    // here — see `actingTenant` for the on-client form, which does gate.
    this.#actingTenantId = options.actingTenantId === undefined
      ? undefined
      : requireUuid(options.actingTenantId, 'AxiamClientOptions.actingTenantId');
    // §27.2 rule 1: acquiring a handle performs no I/O and is not meant to be
    // observable. Copying the *descriptors* keeps the generated getters lazy,
    // so constructing a client does not construct 24 namespace objects; a
    // plain `Object.assign` would invoke every getter here.
    Object.defineProperties(this, Object.getOwnPropertyDescriptors(managementNamespaces(this)));
  }

  /** §17 decision memo. Disabled unless `decisionMemoTtlMs` was configured. Shared by every handle over this session (contract 1.51: moved onto `session` so `actingTenant()`'s clone shares it too). */
  get decisionMemo(): DecisionMemo {
    return this.session.decisionMemo;
  }

  /** §19 telemetry dispatcher. Empty unless a hook was installed. Shared by every handle over this session. */
  get telemetry(): TelemetryReporter {
    return this.session.telemetry;
  }

  /**
   * CONTRACT.md §6.2 rule 4 — whether this client's connections will offer
   * `X25519MLKEM768`, per transport, in this runtime as configured. No I/O.
   *
   * `rest` is about THIS client: it is `true` only when the session's HTTPS
   * agent is one the SDK built with the hybrid-first group list and the
   * runtime offers TLS 1.3. A session the caller built around their own axios
   * instance or agent is the caller's, is never modified, and reports
   * `false`, as does every browser client (the platform owns TLS there).
   * `grpc` and `amqp` are {@link postQuantumKexAvailable}'s answers for the
   * connections this SDK opens on those transports.
   */
  postQuantumKexAvailable(): PostQuantumKexAvailability {
    const runtime = postQuantumKexAvailable();
    return {
      ...runtime,
      rest: runtime.rest && agentOffersPq(this.session.axios.defaults.httpsAgent),
    };
  }

  /**
   * CONTRACT.md §6.2 rule 5 — the TLS key-exchange group (`NamedGroup` name,
   * e.g. `"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`) the most recent REST
   * connection of this client negotiated, for diagnostics. `"unknown"` when
   * Node does not name the group of that connection (Node 22 does not name the
   * hybrid ones, Node 26 does); `undefined` before the first HTTPS connection,
   * in a browser, or when the session's agent is not one this SDK built. Not a
   * secret.
   */
  negotiatedKeyExchangeGroup(): string | undefined {
    return negotiatedGroupFor(this.session.axios);
  }

  /**
   * CONTRACT.md §5.2 rule 1 (contract 1.51) — act on another tenant of the
   * caller's organization, without a second login.
   *
   * Returns a **new handle** over this same `session` (§9's refresh guard,
   * §17's decision memo, the cookie jar/token manager — everything the
   * session holds — stay shared); `this` is unchanged. That is deliberate: a
   * provisioning task holding one login result but acting on several tenants
   * builds one handle per tenant and can run them concurrently without either
   * rewriting the other's `X-Axiam-Tenant` between deciding and sending.
   *
   * Meaningful only for an **organization-level** principal (§5.2): such a
   * principal is already a principal of every tenant in its organization, so
   * switching what it acts on needs no re-login. For an ordinary tenant
   * principal the same header change gets a `403` from the server.
   *
   * **Gating** (§5.2 rule 1's "gate on what the SDK knows, and let the server
   * decide the rest"):
   * - `tenantId` MUST be a UUID — refused client-side (`NetworkError`, zero
   *   wire calls) otherwise, the same §2 client-side error §27.4 rule 2 uses.
   *   The server parses the header as a UUID and silently ignores a value
   *   that does not, then answers for the caller's own tenant — a helper
   *   that forwarded a non-UUID would report success about the wrong one.
   * - When this session holds a completed login's reach (`session.principalScope`
   *   is set — a password/MFA/OPAQUE/WebAuthn/MFA-setup login has reported
   *   one), the switch is refused client-side (`AuthzError`, zero wire calls)
   *   unless `organizationLevel` is `true`, and refused when `reachableTenantIds`
   *   is present and does not name `tenantId` (§5.2.3 rule 4).
   * - A session holding **no** login result — a service account from
   *   `authenticateDevice()`, or a client an application injected a token
   *   into directly — has nothing to gate on: the header is sent as asked,
   *   and the server's `403` is the answer.
   *
   * **REST-only** (§5.2 rule 1). The gRPC interceptor reads no acting-tenant
   * metadata — the server's gRPC interceptor takes the tenant from the
   * bearer token's own claim, not from a header — so a gRPC call made through
   * this handle still acts on the token's tenant whatever this says. The SDK
   * does not invent a metadata key for it.
   */
  actingTenant(tenantId: string): AxiamClient {
    requireUuid(tenantId, 'tenantId');
    const scope = this.session.principalScope;
    if (scope !== undefined) {
      if (!scope.organizationLevel) {
        throw new AuthzError(
          'actingTenant() is meaningful only for an organization-level principal ' +
            '(CONTRACT.md §5.2 rule 1); this session\'s login result reported organizationLevel: false',
        );
      }
      if (scope.reachableTenantIds !== undefined && !uuidListIncludes(scope.reachableTenantIds, tenantId)) {
        throw new AuthzError(
          `actingTenant(${JSON.stringify(tenantId)}) is outside this principal's ` +
            'reachableTenantIds (CONTRACT.md §5.2.3 rule 4)',
        );
      }
    }
    return this.#cloneWithActingTenant(tenantId);
  }

  /**
   * Stop acting on another tenant — the inverse of {@link actingTenant}.
   *
   * Returns a new handle over the same session that sends no
   * `X-Axiam-Tenant` header at all, exactly as a client that never called
   * `actingTenant` does. `this` is unchanged.
   */
  clearActingTenant(): AxiamClient {
    return this.#cloneWithActingTenant(undefined);
  }

  /**
   * The `X-Axiam-Tenant` header this handle sends, or `undefined` when it
   * acts on no other tenant — the common case, and the only one before
   * contract 1.51.
   *
   * @internal — read by auth.ts/authz.ts/management/request.ts so the header
   * reaches every call site §5.2 rule 1 names (management, check_access /
   * batch_check, refresh, logout, and the self-service/WebAuthn posts) from
   * one place rather than 1.51 re-deriving it at each of them.
   */
  actingTenantHeaders(): Record<string, string> | undefined {
    return this.#actingTenantId === undefined
      ? undefined
      : { 'X-Axiam-Tenant': this.#actingTenantId };
  }

  /** @internal — the raw value, for the §17 memo key (contract 1.51: the key includes the acting tenant). */
  get actingTenantId(): string | undefined {
    return this.#actingTenantId;
  }

  /**
   * Build the new handle {@link actingTenant}/{@link clearActingTenant}
   * return, via the real constructor (never `Object.create` bypassing it —
   * `#actingTenantId` is a genuine private class field, which only the
   * constructor can install; an instance built any other way throws on the
   * first access to it).
   *
   * Passes `this.session` itself as the pre-built session, so the clone
   * shares it exactly as `createNodeClient` shares a `NodeSession` between
   * the client it builds and every transport attached to it — §9's refresh
   * guard, §17's decision memo, `session.principalScope`, the cookie jar and
   * token manager (Node persona) all stay one shared object, not duplicated.
   * The synthetic options object below carries only what the constructor
   * still reads when a session is supplied (§5.2 rule 1's shape check on
   * `actingTenantId`) — `session.interceptorsInstalled` (set `true` by the
   * very first `AxiamClient` built over this session) stops the constructor
   * from re-installing the CSRF/refresh interceptors a second time.
   */
  /**
   * A handle for one operation of several requests: each of them refuses to go out once the
   * session differs from the one held now (§9 rule 10).
   * @internal
   */
  pinned(): AxiamClient {
    const handle = this.#cloneWithActingTenant(this.#actingTenantId);
    handle.#pinnedEpoch = this.#pinnedEpoch ?? this.session.credentialEpoch;
    return handle;
  }

  /**
   * The request marks of a {@link pinned} handle, `undefined` for any other; raises if its session
   * is already gone. The marks have that checked again as the credentials are attached.
   * @internal
   */
  pinnedMarks(): SessionRequestMarks | undefined {
    if (this.#pinnedEpoch === undefined) return undefined;
    this.session.requireCurrent(this.#pinnedEpoch);
    return { axiamEpoch: this.#pinnedEpoch, axiamPinned: true };
  }

  #cloneWithActingTenant(actingTenantId: string | undefined): AxiamClient {
    const options: AxiamClientOptions = {
      baseUrl: this.session.baseUrl,
      tenantId: this.session.tenantId,
      tenantSlug: this.session.tenantSlug,
      ...(actingTenantId !== undefined ? { actingTenantId } : {}),
    };
    return new AxiamClient(options, this.session);
  }

  /**
   * Declarative management — CONTRACT.md §27.6.
   *
   * `client.manifest.plan(m)` says what would change and writes nothing;
   * `client.manifest.apply(m)` reconciles.
   */
  get manifest(): ManifestApi {
    return new ManifestApi(this);
  }

  /**
   * Every §27 namespace behind one accessor (§27.2 rule 4).
   *
   * `client.management.users` and `client.users` are the same handle; this
   * exists for callers who prefer the management surface not to be mixed in
   * with §1's eight methods when reading a call site.
   */
  get management(): ManagementNamespaces {
    return managementNamespaces(this);
  }

  /**
   * Release this client's local resources (CONTRACT.md §18).
   *
   * Idempotent — calling it twice is not an error. Cleanup runs from error
   * paths, and an error path that itself throws hides the original failure.
   *
   * **This does not log out.** §18.1 rule 5: shutting down a client releases
   * *local* resources and never reaches the network. The server-side session
   * deliberately outlives the client object, which is what lets a process
   * restart and resume; a `close()` that logged out would silently end every
   * user's session on each deploy. Call {@link logout} first if ending the
   * session is what you want.
   *
   * After this returns, any operation on the client rejects rather than
   * silently reconnecting.
   */
  close(): void {
    // §18 shutdown flag now lives on `session` (contract 1.51): every handle
    // over one session — this client and any `actingTenant()`/
    // `clearActingTenant()` clone of it — closes together, exactly as the
    // Rust reference's `Arc<AxiamClientInner>` closes every handle over it.
    this.session.closed = true;
    // §9 rule 8, §18.1 rule 3: a late refresh is discarded and no credential stays.
    this.session.discardSession();
    this.decisionMemo.clear();
  }

  /**
   * Throws if {@link close} has been called (§18.1 rule 4).
   *
   * @internal
   */
  ensureOpen(): void {
    this.session.ensureOpen();
  }

  /**
   * §16 options for `operation`, bound to this client's switch and telemetry.
   *
   * @internal
   */
  retryOptions(operation: string): RetryOptions {
    return {
      idempotent: true,
      operation,
      enabled: this.session.retryEnabled,
      telemetry: this.telemetry.dispatcher,
    };
  }

  /** `POST /api/v1/auth/login` (§1, D-18). */
  login(email: string, password: string): Promise<LoginResult> {
    return this.session.changeCredentials((signIn) => authMethods.login(this, email, password, signIn));
  }

  /**
   * `POST /api/v1/auth/device` (§6.1 rules 6–10, contract 1.51) — the mTLS
   * device login: authenticate by the client certificate this client was
   * built with (`clientCert`/`clientKey`) rather than a username/password.
   * No request body; identity comes entirely from the TLS handshake.
   *
   * **Reachable only when this client was constructed with a client
   * certificate.** Elsewhere it fails client-side with `AuthError`, with
   * zero wire calls — going to the wire would only earn the `401` the
   * server already knows it would give.
   *
   * Adopts the returned {@link DeviceToken} as this client's credential
   * exactly as a completed `login()` is adopted: every subsequent
   * same-origin REST request carries it as `Authorization: Bearer`. **There
   * is no refresh token** — a device re-authenticates by calling this
   * operation again, and a later `401` on the adopted token surfaces as
   * `AuthError` without a refresh attempt.
   */
  authenticateDevice(): Promise<DeviceToken> {
    return this.session.changeCredentials((signIn) => authMethods.authenticateDevice(this, signIn));
  }

  /**
   * OPAQUE login (§23) — the password never leaves this process.
   *
   * Returns the same `LoginResult` as {@link login}, including the
   * `mfa_required` branch, so one result handler serves both. Rejects with a
   * `NetworkError` naming OPAQUE when the tenant has it disabled, so a caller
   * can fall back to {@link login} rather than mistaking it for a bad password.
   *
   * **Only that case may fall back.** Any other rejection is a failed login,
   * and retrying it over {@link login} would hand the plaintext to a server
   * that just failed to prove it holds the record.
   */
  loginOpaque(usernameOrEmail: string, password: string): Promise<LoginResult> {
    return this.session.changeCredentials((signIn) =>
      opaqueMethods.loginOpaque(this, usernameOrEmail, password, signIn),
    );
  }

  /**
   * Build an OPAQUE registration record to send with any request that sets a
   * password (§23), sealed against the tenant this client is **acting on**.
   * The server cannot build one — it never sees the plaintext.
   *
   * Right for creating **another** account (§27 `users.create`); for the
   * caller's *own* password change use {@link opaqueEnrollmentForSelf}, which
   * seals against the tenant the account lives in (§5.2.2 rule 2).
   *
   * Asynchronous because it performs a `register/start` round trip: the
   * envelope is sealed under the server's oblivious PRF, so unlike the SRP
   * verifier this replaces there is no offline computation that produces a
   * valid record.
   */
  opaqueEnrollment(password: string): Promise<opaqueMethods.OpaqueEnrollment> {
    return opaqueMethods.opaqueEnrollment(this, password);
  }

  /**
   * Build an OPAQUE registration record for the **caller's own** new password,
   * sealed against the tenant the caller's account lives in (§5.2.2 rule 2).
   *
   * Identical to {@link opaqueEnrollment} for every ordinary principal — the
   * two tenants are the same value there. They diverge for an
   * organization-level principal that has selected another tenant to act on,
   * and a record sealed against the acting one is refused with *"the OPAQUE
   * session was issued for a different tenant"*.
   *
   * Requires a completed login: the principal tenant is reported by the login
   * response, so there is nothing to seal against before then.
   */
  opaqueEnrollmentForSelf(password: string): Promise<opaqueMethods.OpaqueEnrollment> {
    return opaqueMethods.opaqueEnrollmentForSelf(this, password);
  }

  /**
   * Whether this installation can perform OPAQUE (§23.2).
   *
   * Asynchronous, and genuinely able to answer `false`: `@axiam/opaque-wasm` is
   * an optional peer dependency, so an installation that skipped it reports
   * rather than throwing at login time.
   */
  opaqueAvailable(): Promise<boolean> {
    return opaqueMethods.opaqueAvailable();
  }

  /** `POST /api/v1/auth/mfa/verify` (§1, D-18). Completes the two-phase flow started by login(). */
  verifyMfa(mfaToken: string, code: string): Promise<LoginResult> {
    return this.session.changeCredentials((signIn) => authMethods.verifyMfa(this, mfaToken, code, signIn));
  }

  /** `POST /api/v1/auth/refresh` (§1). Usually driven reactively by the response interceptor (D-07). */
  refresh(): Promise<void> {
    return authMethods.refresh(this);
  }

  /**
   * `POST /api/v1/auth/logout` (§1, §9 rule 9). This client forgets the session first, whatever
   * follows; the call succeeds only when the server answers `204`. After a failure the session may
   * still be live: do not tell the person that they are signed out. In a browser, where the cookies
   * can still be valid, they may still be signed in.
   */
  logout(): Promise<void> {
    return authMethods.logout(this);
  }

  /** `POST /api/v1/authz/check` (§1, FND-04). */
  checkAccess(check: AccessCheck): Promise<AccessDecision> {
    return authzMethods.checkAccess(this, check);
  }

  /** `can` — alias for checkAccess targeting browser/UI scenarios (§1 note). */
  can(action: string, resourceId: string, scope?: string): Promise<boolean> {
    return authzMethods.can(this, action, resourceId, scope);
  }

  /** `POST /api/v1/authz/check/batch` (§1). Results preserve input order. */
  batchCheck(checks: AccessCheck[]): Promise<AccessDecision[]> {
    return authzMethods.batchCheck(this, checks);
  }

  // -------------------------------------------------------------------------
  // §24 WebAuthn / passkeys — the relying-party layer
  //
  // These six work in Node as well as the browser: a service completing a
  // ceremony its native client ran is the relying party, exactly as a browser
  // is. The ceremony itself — the half that needs an authenticator — is
  // `axiam-sdk/browser` (§24.6).
  // -------------------------------------------------------------------------

  /** `POST /api/v1/auth/webauthn/register/start` (§24.1). Requires a session: a console sign-in's (§34.11 (a)). */
  webauthnRegisterStart(): Promise<webauthnMethods.WebauthnRegistrationChallenge> {
    return webauthnMethods.webauthnRegisterStart(this);
  }

  /**
   * `POST /api/v1/auth/webauthn/register/finish` (§24.1). Requires a session: a console sign-in's (§34.11 (a)).
   *
   * `currentPassword` (contract 1.74, §5.2 rule 4): required by the server when
   * the account already has a confirmed factor (`400` without it, `401` when
   * wrong); omitted from the body when not given. A directory (LDAP, Active
   * Directory) account sends its directory password for every factor, the first included. Not
   * re-sent by the §9 refresh guard after a `401`.
   */
  webauthnRegisterFinish(
    stateToken: Sensitive<string> | string,
    credentialName: string,
    response: WebauthnRegistrationResponse | string,
    currentPassword?: Sensitive<string> | string,
    more?: StepUpOptions,
  ): Promise<WebauthnCredential> {
    return webauthnMethods.webauthnRegisterFinish(
      this,
      stateToken,
      credentialName,
      response,
      currentPassword,
      more,
    );
  }

  /**
   * `POST /api/v1/auth/webauthn/step-up/start` (§24.1, contract 1.77): the challenge for
   * `SecondFactorProof.passkey`. It signs nobody in and changes no session.
   */
  webauthnStepUpStart(): Promise<webauthnMethods.WebauthnAuthenticationChallenge> {
    return webauthnMethods.webauthnStepUpStart(this);
  }

  /** `POST /api/v1/auth/webauthn/authenticate/start` (§24.1) — passkey as a second factor. */
  webauthnAuthenticateStart(
    challengeToken: Sensitive<string> | string,
  ): Promise<webauthnMethods.WebauthnAuthenticationChallenge> {
    return webauthnMethods.webauthnAuthenticateStart(this, challengeToken);
  }

  /** `POST /api/v1/auth/webauthn/authenticate/finish` (§24.1). Leaves the client authenticated (§24.3). */
  webauthnAuthenticateFinish(
    stateToken: Sensitive<string> | string,
    response: WebauthnAuthenticationResponse | string,
  ): Promise<webauthnMethods.WebauthnLoginResult> {
    return this.session.changeCredentials((signIn) =>
      webauthnMethods.webauthnAuthenticateFinish(this, stateToken, response, signIn),
    );
  }

  /** `POST .../authenticate/discoverable/start` (§24.1) — usernameless sign-in. */
  webauthnDiscoverableStart(
    workspace?: WebauthnWorkspace,
  ): Promise<webauthnMethods.WebauthnAuthenticationChallenge> {
    return webauthnMethods.webauthnDiscoverableStart(this, workspace);
  }

  /** `POST .../authenticate/discoverable/finish` (§24.1). Leaves the client authenticated (§24.3). */
  webauthnDiscoverableFinish(
    stateToken: Sensitive<string> | string,
    response: WebauthnAuthenticationResponse | string,
  ): Promise<webauthnMethods.WebauthnLoginResult> {
    return this.session.changeCredentials((signIn) =>
      webauthnMethods.webauthnDiscoverableFinish(this, stateToken, response, signIn),
    );
  }

  /**
   * `POST /api/v1/auth/webauthn/setup/register/start` (§24.1, contract 1.45)
   * — the WebAuthn twin of `mfaSetupEnroll`. Takes no session; the setup
   * token from `login()`'s `mfa_setup_required` outcome is the only credential.
   */
  webauthnSetupRegisterStart(
    setupToken: Sensitive<string> | string,
  ): Promise<webauthnMethods.WebauthnRegistrationChallenge> {
    return webauthnMethods.webauthnSetupRegisterStart(this, setupToken);
  }

  /**
   * `POST /api/v1/auth/webauthn/setup/register/finish` (§24.1, contract 1.45)
   * — the WebAuthn twin of `mfaSetupConfirm`. Adopts credentials exactly as
   * `mfaSetupConfirm` does (§25.2 rule 2): it completes the login `login()`
   * left interrupted.
   */
  webauthnSetupRegisterFinish(
    setupToken: Sensitive<string> | string,
    stateToken: Sensitive<string> | string,
    credentialName: string,
    response: WebauthnRegistrationResponse | string,
  ): Promise<LoginResult> {
    return this.session.changeCredentials((signIn) => webauthnMethods.webauthnSetupRegisterFinish(
      this,
      setupToken,
      stateToken,
      credentialName,
      response,
      signIn,
    ));
  }

  // -------------------------------------------------------------------------
  // §28.12 RFC 7592 client configuration (contract 1.53)
  //
  // The three requests go out on a session-free transport: no cookie, no SDK
  // access token, no CSRF header, no redirect following, and a 401 never
  // enters the §9 refresh guard (§28.12.2 rule 3). Server-side helpers: a
  // browser follows redirects itself and cannot be told not to.
  // -------------------------------------------------------------------------

  /**
   * `GET registration_client_uri` (RFC 7592 §2.1, CONTRACT.md §28.12) — read
   * this client's registration.
   *
   * @remarks
   * The result carries neither the token nor the client secret: the server
   * never returns them on a read. It does carry every member an update needs
   * (unknown ones in `extra`), so the usual update is "read, change a field,
   * update".
   *
   * `registrationClientUri` is used **verbatim**, query included, and only at
   * this client's configured origin: a URI whose scheme, host or port differs
   * from `baseUrl` — or an `http` URI unless `baseUrl` is `http` on a loopback
   * host — is refused locally with a `ValidationError` and no request
   * (§28.12.2 rule 1). The token travels in `Authorization: Bearer` only.
   *
   * Retried per §16 on a transport failure, `408`, `429` or `5xx` — never on
   * another `4xx`. A `401 invalid_token` (an unknown client, a wrong or
   * rotated-away token, another tenant's client, a client with no token: the
   * server never says which) is an `OAuthProtocolError` and never refreshes the
   * SDK's session.
   */
  readClientRegistration(
    registrationClientUri: string,
    registrationAccessToken: Sensitive<string> | string,
  ): Promise<ClientRegistration> {
    return registrationMethods.readClientRegistration(this, registrationClientUri, registrationAccessToken);
  }

  /**
   * `PUT registration_client_uri` (RFC 7592 §2.2, CONTRACT.md §28.12) —
   * **replace** this client's registration, and receive a **rotated** token.
   *
   * @remarks
   * `metadata` is the **whole** registration: a member it omits is a member the
   * server deletes. Start from {@link readClientRegistration}'s result, which
   * carries every member (`jwks` / `jwks_uri` and unknown ones included), and
   * change what you mean to change. The SDK sets `client_id` to
   * `metadata.client_id` and never sends `registration_access_token`,
   * `registration_client_uri`, `client_secret_expires_at`,
   * `client_id_issued_at` or `client_secret`.
   *
   * **Persist the returned `registration_access_token` before doing anything
   * else.** From the moment the server answers it is the only valid token: the
   * one you presented is dead for every operation.
   *
   * **Never retried** — not on a transport error, not on a `5xx`. An update
   * that reached the server and lost its response has already rotated the
   * token; repeating it with the old one is a `401` that locks you out of your
   * own registration. On a lost answer, read the registration with the token
   * you hold: a `401` means the update landed.
   */
  updateClientRegistration(
    registrationClientUri: string,
    registrationAccessToken: Sensitive<string> | string,
    metadata: ClientRegistration,
  ): Promise<ClientRegistration> {
    return registrationMethods.updateClientRegistration(
      this,
      registrationClientUri,
      registrationAccessToken,
      metadata,
    );
  }

  /**
   * `DELETE registration_client_uri` (RFC 7592 §2.3, CONTRACT.md §28.12) —
   * delete this client's registration. A `204` resolves.
   *
   * @remarks
   * **Never retried**: a retry after a lost `204` would read `401` and report a
   * successful deletion as a failure.
   */
  deleteClientRegistration(
    registrationClientUri: string,
    registrationAccessToken: Sensitive<string> | string,
  ): Promise<void> {
    return registrationMethods.deleteClientRegistration(this, registrationClientUri, registrationAccessToken);
  }

  // -------------------------------------------------------------------------
  // §25 Account lifecycle and MFA enrolment
  // -------------------------------------------------------------------------

  /** `POST /api/v1/auth/mfa/enroll` (§25.1) — voluntary TOTP enrolment, by a user with a console sign-in (§34.11 (a)). */
  mfaEnroll(): Promise<accountMethods.MfaEnrollment> {
    return accountMethods.mfaEnroll(this);
  }

  /**
   * `POST /api/v1/auth/mfa/confirm` (§25.1) — activate the factor `mfaEnroll` offered.
   * Takes a console sign-in only (§34.11 (a)).
   *
   * `currentPassword` (contract 1.74, §5.2 rule 4): required by the server when
   * the account already has a confirmed factor (`400` without it, `401` when
   * wrong); omitted from the body when not given. A directory (LDAP, Active
   * Directory) account sends its directory password for every factor, the first included. Not
   * re-sent by the §9 refresh guard after a `401`.
   */
  mfaConfirm(
    totpCode: string,
    currentPassword?: Sensitive<string> | string,
    more?: StepUpOptions,
  ): Promise<boolean> {
    return accountMethods.mfaConfirm(this, totpCode, currentPassword, more);
  }

  /** `POST /api/v1/auth/mfa/setup/enroll` (§25.1) — start the enrolment a `login()` demanded. */
  mfaSetupEnroll(setupToken: Sensitive<string> | string): Promise<accountMethods.MfaEnrollment> {
    return accountMethods.mfaSetupEnroll(this, setupToken);
  }

  /** `POST /api/v1/auth/mfa/setup/confirm` (§25.1) — finish it, completing the interrupted login. */
  mfaSetupConfirm(setupToken: Sensitive<string> | string, totpCode: string): Promise<LoginResult> {
    return this.session.changeCredentials((signIn) =>
      accountMethods.mfaSetupConfirm(this, setupToken, totpCode, signIn),
    );
  }

  /** `POST /api/v1/auth/verify-email` (§25.1). */
  verifyEmail(token: Sensitive<string> | string, tenantId: string): Promise<void> {
    return accountMethods.verifyEmail(this, token, tenantId);
  }

  /**
   * `POST /api/v1/auth/resend-verification` (§25.1) — the unauthenticated
   * resend. Resolves whatever the outcome; use {@link resendOwnVerification}
   * when there is a session (§25.7).
   */
  resendVerification(email: string, tenantId: string): Promise<void> {
    return accountMethods.resendVerification(this, email, tenantId);
  }

  /**
   * `POST /api/v1/users/me/resend-verification` (§25.1, §25.7) — the
   * authenticated resend, which takes no address and reports what happened.
   */
  resendOwnVerification(): Promise<void> {
    return accountMethods.resendOwnVerification(this);
  }

  /** `POST /api/v1/auth/reset` (§25.1). Resolves whether or not the address exists (§25.4). */
  requestPasswordReset(request: accountMethods.PasswordResetRequest): Promise<void> {
    return accountMethods.requestPasswordReset(this, request);
  }

  /** `GET /api/v1/auth/reset/context` (§25.1) — the OPAQUE policy for a reset token's account. */
  passwordResetContext(
    token: Sensitive<string> | string,
  ): Promise<accountMethods.PasswordResetContext> {
    return accountMethods.passwordResetContext(this, token);
  }

  /** `POST /api/v1/auth/reset/confirm` (§25.1). */
  confirmPasswordReset(confirmation: accountMethods.PasswordResetConfirmation): Promise<void> {
    return accountMethods.confirmPasswordReset(this, confirmation);
  }

  // -------------------------------------------------------------------------
  // §38 Linking a sign-in provider to an existing account (contract 1.74)
  //
  // Self-service operations on the signed-in person's own account. Every one
  // takes the token of a **console sign-in** (`login`, `loginOpaque`, a passkey
  // sign-in, `verifyMfa`, `ssoComplete`, …) and nothing else: a token minted
  // for an OAuth2 client — §12, §14, §33 or §37, a native sign-in's included —
  // is refused `403`, and this SDK does not try another credential on that
  // `403` (§38.1 rule 9). An app that signed its user in with
  // `loginWithProviderIdToken` cannot link a second provider through these: it
  // signs the person in to the console session first, or sends them to the
  // AXIAM console.
  //
  // None is retried (§38.1 rule 12) on any status; the ones that carry
  // `currentPassword` are not replayed by the §9 refresh guard after a `401`
  // either — a `401` there is a wrong password as often as an expired session,
  // and the lockout policy counts every attempt. Refresh and call again
  // yourself if it was the session. Errors map per §38.2: `400`
  // `ValidationError` (a `NetworkError`), `401` `AuthError`, `403` `AuthzError`,
  // `404` `NotFoundError`, `409` `ConflictError` (an `AuthzError`), `429`
  // `NetworkError`.
  // -------------------------------------------------------------------------

  /**
   * `GET /api/v1/users/me/federation-links` (§38) — the caller's links, and
   * the providers of the tenant they could link.
   *
   * `protocol` and `providerKind` are open sets: a value this SDK does not list
   * reaches you as itself. With `managed: true` a provider manages the account
   * and refuses its changes (§38.1 rule 19). A provider with `linkableInBrowser: false` (SAML,
   * Sign in with Apple) cannot go through {@link startProviderLink}; one with
   * `linkableWithNativeToken: true` can go through {@link linkProviderIdToken}.
   */
  listMyProviderLinks(): Promise<linkMethods.MyProviderLinks> {
    return linkMethods.listMyProviderLinks(this);
  }

  /**
   * `POST /api/v1/users/me/federation-links/start` (§38) — begin linking a
   * provider in the browser.
   *
   * Returns the provider's `authorizeUrl` and the `state`. **The application**
   * sends the browser to `authorizeUrl`; at `redirectUri` it passes the
   * returned `state` and `code` to {@link completeProviderLink}. The SDK opens
   * no URL, follows no redirect and generates no PKCE or nonce — the server
   * holds them (§38.1 rule 11). `redirectUri` must be on the deployment's SPA
   * origin list and is sent verbatim.
   *
   * **Start and complete on this same client** (§38.1 rule 10): the response
   * sets a browser-binding cookie that `complete` must present. In a browser
   * both requests carry credentials; in Node the cookie lives in this client's
   * jar (`createNodeClient` / `createNodeSession`), so a second client cannot
   * complete the link.
   *
   * `currentPassword` is required (step-up, §38.1 rule 2): `400` without it,
   * `401` when wrong, `403` for an account with no password of its own.
   * `invitationToken` — the secret from an administrator's
   * `users.inviteProviderLink` mail — is spent by a successful start and
   * omitted from the body when not given.
   */
  startProviderLink(
    federationConfigId: string,
    redirectUri: string,
    currentPassword: Sensitive<string> | string,
    invitationToken?: Sensitive<string> | string,
    factorProof?: SecondFactorProof,
  ): Promise<linkMethods.ProviderLinkStart> {
    return linkMethods.startProviderLink(this, federationConfigId, redirectUri, currentPassword, invitationToken, factorProof);
  }

  /**
   * `POST /api/v1/users/me/federation-links/complete` (§38) — finish a link
   * {@link startProviderLink} began, with the `state` and `code` the provider
   * returned to the `redirectUri`.
   *
   * `alreadyLinked: true` is a success, not an error. Show
   * `result.link.externalAccount` to the person before calling the link done
   * (§38.1 rule 13). `401` for an unknown, spent, expired or foreign state, a
   * missing binding cookie (another client started it), or a provider that did
   * not authenticate the user again; `409` when the identity is linked to
   * another account — never turn that into an unlink and re-link.
   */
  completeProviderLink(
    state: string, code: Sensitive<string> | string,
    callback?: linkMethods.CallbackReturn,
  ): Promise<linkMethods.ProviderLinkResult> {
    return linkMethods.completeProviderLink(this, state, code, callback);
  }

  /**
   * `DELETE /api/v1/users/me/federation-links/{linkId}` (§38) — remove one of
   * the caller's links. The body `{ "current_password": … }` rides on the
   * `DELETE`. Resolves on `204`.
   *
   * `409` when the link is the account's last way in (no password it chose, no
   * other link, no directory binding, no passkey); `404` for a link that is
   * not the caller's.
   */
  unlinkProvider(
    linkId: string, currentPassword: Sensitive<string> | string,
    factorProof?: SecondFactorProof,
  ): Promise<void> {
    return linkMethods.unlinkProvider(this, linkId, currentPassword, factorProof);
  }

  /**
   * `POST /api/v1/users/me/federation-links/native` (§38, row 3) — link the
   * provider identity behind an ID token a native provider SDK (Google, Apple,
   * Facebook Limited Login) issued to the app, to the signed-in caller.
   *
   * Works in the browser, Node and React Native alike: it is an ordinary
   * authenticated request on this client's console session, not a token
   * endpoint call. `provider` is the provider's UUID or `provider_slug`, sent
   * verbatim. `nonce` is the **raw** nonce whose SHA-256 hex the provider SDK
   * was given — bare, wrapped, or the `{ raw, hashed }` pair `nativeNonce()`
   * (`axiam-sdk/node`) returns; elsewhere generate the pair with the platform's
   * CSPRNG and SHA-256 exactly as §37.4 describes. Never hashed here.
   *
   * Requires a console sign-in (§38.1 rule 9): the token set
   * `loginWithProviderIdToken` returns is an OAuth2-client token and is refused
   * `403`. Every refusal of the ID token is one generic `400`; the recovery is
   * a **fresh** ID token with a **fresh** nonce. `alreadyLinked: true` is a
   * success; show `result.link.externalAccount` to the person.
   */
  linkProviderIdToken(
    provider: string,
    idToken: Sensitive<string> | string,
    nonce: linkMethods.RawProviderNonce,
    currentPassword: Sensitive<string> | string,
    factorProof?: SecondFactorProof,
  ): Promise<linkMethods.ProviderLinkResult> {
    return linkMethods.linkProviderIdToken(this, provider, idToken, nonce, currentPassword, factorProof);
  }

  // §38.1 rules 14-18 (contract 1.75). Every one is sent once: a `401` starts
  // no refresh and no replay, and the SDK never starts a step-up, signs in,
  // accepts or declines by itself. Start and complete on this same client: the
  // browser-binding cookie of the start is needed at the end (rule 10).

  /**
   * `POST /api/v1/users/me/federation-links/step-up/start` (§38.1 rule 14):
   * for an account without a password, begin a new sign-in at a provider it is
   * already linked to. Use it when `listMyProviderLinks` says `stepUp:
   * 'provider'`, with a link whose `canStepUp` is `true`.
   *
   * Send the browser to `authorizeUrl`; at `redirectUri` compare `state`, then
   * pass it and `code` to {@link completeProviderLinkStepUp}. The provider may
   * return `error` instead of `code`, an open set (`another_identity`,
   * `sign_in_time_missing`, `sign_in_too_old`, `provider_error`, its own codes).
   *
   * `403` `step_up_unavailable`: this provider cannot prove a new sign-in, which
   * can happen for a link whose `canStepUp` is `true` too. `400`: the account has
   * a password; send that.
   */
  startProviderLinkStepUp(linkId: string, redirectUri: string): Promise<linkMethods.ProviderLinkStart> {
    return linkMethods.startProviderLinkStepUp(this, linkId, redirectUri);
  }

  /**
   * `POST /api/v1/users/me/federation-links/step-up/complete` (§38.1 rule 14).
   * The token goes into {@link linkMethods.LinkProof.stepUpToken} for one start,
   * native link, unlink or accept.
   *
   * `403` `step_up_unavailable` with `reasonCode` `sign_in_time_missing` or
   * `sign_in_too_old`: for the second, sign out at the provider and try again;
   * for the first, use another linked provider or a password. `401` when the
   * person signed in with another identity, or on another client.
   */
  completeProviderLinkStepUp(
    state: string, code: Sensitive<string> | string,
    callback?: linkMethods.CallbackReturn,
  ): Promise<linkMethods.ProviderLinkStepUp> {
    return linkMethods.completeProviderLinkStepUp(this, state, code, callback);
  }

  /**
   * {@link startProviderLink} with a proof of either kind (§38.1 rule 15).
   *
   * `403` `step_up_required`: sign in again at a linked provider. `403`
   * `step_up_unavailable`: that is not possible; with `reasonCode`
   * `managed_by_provider` only an administrator can change the links, or invite
   * the person (`invitationToken`). Whether an account without a password can set
   * one by "forgot password" depends on its providers. Show the server's message
   * (`serverMessage`), or use `firstPassword` of {@link listMyProviderLinks}; do
   * not add advice of your own.
   */
  startProviderLinkWithProof(
    federationConfigId: string,
    redirectUri: string,
    proof: linkMethods.LinkProof,
    invitationToken?: Sensitive<string> | string,
    factorProof?: SecondFactorProof,
  ): Promise<linkMethods.ProviderLinkStart> {
    return linkMethods.startProviderLinkWithProof(this, federationConfigId, redirectUri, proof, invitationToken, factorProof);
  }

  /** {@link unlinkProvider} with a proof of either kind (§38.1 rule 15); `403` as in {@link startProviderLinkWithProof}. */
  unlinkProviderWithProof(
    linkId: string, proof: linkMethods.LinkProof,
    factorProof?: SecondFactorProof,
  ): Promise<void> {
    return linkMethods.unlinkProviderWithProof(this, linkId, proof, factorProof);
  }

  /**
   * `POST /api/v1/users/me/federation-links/native/start` (§38.1 rule 16):
   * begin a native link at the server. Give `nonceSha256` to the provider's SDK,
   * ask it for a **new** sign-in, and pass `nonce` and `state` with the ID token
   * to {@link linkProviderIdTokenWithProof}.
   */
  startNativeProviderLink(provider: string): Promise<linkMethods.NativeProviderLinkStart> {
    return linkMethods.startNativeProviderLink(this, provider);
  }

  /**
   * {@link linkProviderIdToken} with a proof of either kind (§38.1 rule 15) and
   * the `state` of {@link startNativeProviderLink}, which new code should pass:
   * with it, an ID token issued before the start is refused (`401`), and so is a
   * sign-in the provider dates before it. A refused attempt is spent.
   */
  linkProviderIdTokenWithProof(
    provider: string,
    idToken: Sensitive<string> | string,
    nonce: linkMethods.RawProviderNonce,
    proof: linkMethods.LinkProof,
    state?: string,
    factorProof?: SecondFactorProof,
  ): Promise<linkMethods.ProviderLinkResult> {
    return linkMethods.linkProviderIdTokenWithProof(this, provider, idToken, nonce, proof, state, factorProof);
  }

  /**
   * `POST /api/v1/auth/federation/link-offer` (§38.1 rule 17): describe the
   * offer a provider sign-in's `409` carried (`AuthzError.linkOffer`). Needs no
   * session. Show the provider with **both** `externalName` and
   * `externalAccount` before asking for a password; the offer does not say
   * whether the account has one.
   *
   * `401` with `reasonCode` `link_offer_invalid`: expired, used, declined, or
   * made with another client.
   */
  getProviderLinkOffer(offer: Sensitive<string> | string): Promise<linkMethods.ProviderLinkOffer> {
    return linkMethods.getProviderLinkOffer(this, offer);
  }

  /** `POST /api/v1/auth/federation/link-offer/decline` (§38.1 rule 17). Also resolves when the offer is already gone. */
  declineProviderLinkOffer(offer: Sensitive<string> | string): Promise<void> {
    return linkMethods.declineProviderLinkOffer(this, offer);
  }

  /**
   * `POST /api/v1/users/me/federation-links/offer/complete` (§38.1 rule 17):
   * link the offer's provider to the account that is signed in now. Call it
   * after an ordinary, complete sign-in (second factor included) through this
   * same client, made after the offer. Then no `proof` is needed.
   *
   * The offer stays valid after `403` (`step_up_required` with `reasonCode`
   * `current_password`: send the password; without one: a step-up token), after
   * `409` with `reasonCode` `signed_in_to_another_account`, and after a `401`
   * without a `reasonCode` (wrong proof). After `401` `link_offer_invalid` it
   * does not. Never repeated by the SDK.
   */
  acceptProviderLinkOffer(
    offer: Sensitive<string> | string,
    proof?: linkMethods.LinkProof,
    factorProof?: SecondFactorProof,
  ): Promise<linkMethods.ProviderLinkResult> {
    return linkMethods.acceptProviderLinkOffer(this, offer, proof, factorProof);
  }
}

/** Canonical 8-4-4-4-12 hex UUID shape. Shape only — no version/variant check, matching §27.4 rule 2's own check elsewhere in this SDK. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * CONTRACT.md §5.2 rule 1 — refuse a non-UUID acting-tenant value
 * client-side, with zero wire calls, the same §2 client-side error §27.4
 * rule 2 uses for a non-UUID path identifier. The server parses the header
 * as a UUID and *silently ignores* a value that does not parse, then
 * answers for the caller's own tenant — reporting success about the wrong
 * one is worse than refusing up front.
 */
function requireUuid(value: string, paramName: string): string {
  if (!UUID_RE.test(value)) {
    throw new NetworkError(
      `${paramName} must be a UUID (CONTRACT.md §5.2 rule 1 / §27.4 rule 2); got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

/**
 * CONTRACT.md §5.2.3 rule 4 / CONTRACT 1.52 N5.6 (C-12): "Tenant ids compare
 * as UUIDs, never as strings. Case and formatting MUST NOT decide reach."
 * `requireUuid`'s `UUID_RE` is deliberately case-insensitive — `actingTenant`
 * accepts an upper-case UUID — so membership in `reachableTenantIds` (the
 * server's own, lower-case canonical spellings) must be judged the same way,
 * or a value `requireUuid` itself accepted as "a UUID naming this tenant"
 * could still be refused as though it named a different one. Lower-casing
 * both sides is the canonical-form normalisation the rule asks for; every
 * value compared here has already passed `UUID_RE`, so there is no other
 * formatting (surrounding braces, missing hyphens, …) left to normalise.
 */
function uuidListIncludes(ids: readonly string[], target: string): boolean {
  const canonical = target.toLowerCase();
  return ids.some((id) => id.toLowerCase() === canonical);
}
