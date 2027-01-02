// loginOpaque / opaqueEnrollment — the OPAQUE (RFC 9807) login path
// (CONTRACT.md §23).
//
// A sibling of `login`, not a replacement. It establishes the same fact — this
// principal knows the password — by a route that never puts the password on the
// wire, and returns the **same** `LoginResult`, so an application can switch a
// tenant to OPAQUE without touching its own code.
//
// The protocol lives in `core/opaque.ts`, which is a loader around the one
// shared implementation and performs no I/O; this module is the HTTP calls and
// the policy around them.

import { AuthError, AxiamError, NetworkError, mapHttpStatusToError, sanitizeAxiosError } from '../core/index.js';
import {
  OpaqueUnavailableError,
  startLogin,
  startRegistration,
  type OpaqueKsfFields,
} from '../core/opaque.js';
import { login, mfaSetupRequired } from './auth.js';
import type { AxiosRequestConfig } from 'axios';
import type { AxiamClient } from './client.js';
import type { SessionRequestMarks, SignIn } from './session.js';
import { recordPrincipalScope, userInfoFromWire } from './auth.js';
import type { LoginResult, LoginSuccessResponseWire, MfaRequiredResponseWire } from './types.js';

const OPAQUE_REGISTER_START_PATH = '/api/v1/auth/opaque/register/start';
const OPAQUE_LOGIN_START_PATH = '/api/v1/auth/opaque/login/start';
const OPAQUE_LOGIN_FINISH_PATH = '/api/v1/auth/opaque/login/finish';

interface LoginStartWire extends OpaqueKsfFields {
  opaque_session: string;
  ke2: string;
  suite: string;
  /**
   * The tenant's `opaque_mode` — `"optional"` or `"required"`, never
   * `"disabled"` (that path answers `404`). Absent from a server older than
   * the field, and read only by §23.4 rule 7's failure branch.
   *
   * It is **not** downgrade protection and must not be presented as such: a
   * hostile server that wanted the plaintext could answer `404` and get the
   * fallback whatever it put here. `required` is what closes that, server-side,
   * by refusing `/auth/login` before examining any credential.
   */
  mode?: string | null;
}

interface RegisterStartWire extends OpaqueKsfFields {
  opaque_session: string;
  registration_response: string;
  suite: string;
}

/**
 * A completed enrolment, to send with any request that sets a password.
 *
 * Two fields, where the SRP verifier it replaces had seven. The server chose
 * the credential identifier, the ciphersuite and the costs and sealed them into
 * `opaque_session` — which is why a client cannot name any of them, and why it
 * cannot enrol a record against somebody else's account.
 */
export interface OpaqueEnrollment {
  /**
   * The `opaque_session` from `register/start`, echoed **verbatim**.
   *
   * Opaque sealed server state carrying the credential identifier, the
   * ciphersuite and the costs. Do not parse, cache, or reuse it across
   * exchanges (§23.4 rule 8) — it is valid for 120 seconds.
   */
  opaque_session: string;
  /** Lowercase-hex serialized RFC 9807 `RegistrationRecord`. */
  registration_record: string;
}

function axiosStatus(err: unknown): number | undefined {
  return (err as { response?: { status?: number } })?.response?.status;
}

function axiosMessage(err: unknown): string {
  return (err as { message?: string })?.message ?? 'request failed';
}

/**
 * Perform a full OPAQUE login (CONTRACT.md §23).
 *
 * Returns the same `LoginResult` as `login`, including the MFA-challenge case,
 * so a caller needs one result handler for both.
 *
 * ## What this does that `login` does not
 *
 * The password never leaves this process. What crosses the wire is a blinded
 * group element and a MAC, neither useful without the account's record **and**
 * the tenant's OPRF seed — so a TLS-terminating proxy, an accidentally verbose
 * request log or a heap dump on the server cannot capture a plaintext password,
 * because the server never has one. It also means a stolen record database is
 * not offline-crackable on its own, which is the property SRP could not offer.
 *
 * It does **not** protect against a compromised AXIAM server, and in a browser
 * it does not protect against AXIAM serving malicious JavaScript.
 *
 * ## What a caller no longer has to do
 *
 * Under SRP this returned only after verifying the server's `M2`, and §23.3
 * rule 6 had to mandate that in capitals because skipping it kept only the half
 * of the protocol that authenticates the client. RFC 9807's AKE authenticates
 * the server during the handshake — opening `KE2` *is* the proof that the
 * server holds the record — so there is no separate check and no way to omit
 * one.
 *
 * ## Errors
 *
 * - `NetworkError` when the tenant has OPAQUE disabled (`404` — a property of
 *   the tenant, not of any user), when `@axiam/opaque-wasm` is not installed,
 *   and when the server names a KSF this SDK cannot perform. These are
 *   configuration or client-side faults, deliberately **not** `AuthError`:
 *   reporting them as a credential failure would send a user off to reset a
 *   password that works, and would stop a caller falling back to `login()`.
 * - `AuthError` for a wrong password, an account that does not exist, and a
 *   server that does not hold the record — indistinguishable by design.
 *   **Nothing is sent to `login/finish` in that case** (§23.4 rule 7), and a
 *   caller must not retry it over `login()`: under `mode: "optional"` this call
 *   has already done so (see below), and in every other case that would hand
 *   the plaintext to a server that just failed to prove itself.
 *
 * ## The one case that is not a failure — §23.4 rule 7
 *
 * When the tenant's `login/start` response says `mode: "optional"`, a failed
 * exchange is not yet a verdict on the credentials: under `optional` every
 * account starts with no registration record and acquires one only when its
 * password is next set, so this call retries over `POST /api/v1/auth/login`
 * with the same credentials and returns that call's outcome — its success on
 * success, its error on failure. Without that, enabling `optional` would lock
 * out every user of a tenant mid-migration.
 *
 * `required`, a response with no `mode` field (a server older than it), and
 * any unrecognised value all fail closed: `AuthError`, no retry, no plaintext
 * password on the wire.
 *
 * `mode` is **not** downgrade protection and is not treated as such — a
 * hostile server that wanted the plaintext could simply answer `404` and get
 * the caller's own fallback. `required` is what closes that, server-side, by
 * refusing `/auth/login` for every principal before examining any credential.
 *
 * ## Cost
 *
 * Runs the tenant's key-stretching function: Argon2id at 19 MiB by default,
 * tens to hundreds of milliseconds of synchronous work. That cost is the point
 * — it is what makes a stolen record expensive to attack even by someone
 * holding the OPRF seed. In a browser, consider a Web Worker.
 */
export async function loginOpaque(
  client: AxiamClient,
  usernameOrEmail: string,
  password: string,
  signIn: SignIn,
): Promise<LoginResult> {
  // §18.1 rule 4: use-after-close is an error, not a reconnect.
  client.ensureOpen();
  // §17.1 rule 9: entries are keyed by subject, so any credential change must
  // drop them, or a re-authentication as a different principal inherits the
  // previous one's decisions.
  client.decisionMemo.clear();

  const exchange = await startLogin(password);

  // Reuses the login body builder so tenant/org resolution cannot drift between
  // the two login paths. The password field is deleted rather than sent — it
  // has no business on this request, and this is the assertion the tests make.
  const body: Record<string, string> = {
    ...client.session.buildLoginBody(usernameOrEmail, ''),
    ke1: exchange.ke1,
  };
  delete body.password;

  let started: LoginStartWire;
  try {
    const response = await client.session.axios.post<LoginStartWire>(
      OPAQUE_LOGIN_START_PATH,
      body,
      { axiamSignInStart: true } satisfies SessionRequestMarks as AxiosRequestConfig,
    );
    started = response.data;
  } catch (err) {
    const status = axiosStatus(err);
    if (status === 404) {
      throw new NetworkError(
        'this tenant does not offer OPAQUE (opaque_mode is disabled); use login() instead',
      );
    }
    if (status !== undefined) {
      throw mapHttpStatusToError(status, axiosMessage(err), { cause: err });
    }
    throw new NetworkError('OPAQUE login/start request failed', sanitizeAxiosError(err));
  }

  // The whole of the client's authentication check. A failure covers both
  // halves of the mutual authentication — the envelope only opens under the
  // right password, and KE2's MAC only verifies if the server holds the record
  // — and nothing further may be sent.
  //
  // A KSF the SDK cannot perform throws `NetworkError` from `buildKsf` and is
  // deliberately allowed to propagate rather than being flattened into an
  // authentication failure.
  let ke3: string;
  // §9 rule 9: an overtaken sign-in sends neither KE3 nor the password.
  client.session.requireLive(signIn);
  try {
    ke3 = exchange.finish(started.ke2, started);
  } catch (err) {
    if (err instanceof NetworkError) throw err;
    // §23.4 rule 7: what happens next depends on `mode`, and only on that.
    //
    // Under `optional` an account with no record is the ordinary case rather
    // than an error — every account has none the moment an operator enables
    // OPAQUE, and they acquire one only as they next set a password — so the
    // failed exchange is not yet a verdict on the credentials. Treating it as
    // final would lock out every user of a tenant mid-migration, which is the
    // state `optional` exists to serve. The retry goes through `login` itself,
    // so the two paths cannot drift on body building, MFA branches or errors.
    //
    // Anything else — `required`, no `mode` at all (a server older than the
    // field), or a value this SDK does not recognise — fails closed: the
    // exchange is over, and no plaintext password goes on the wire.
    if (started.mode === 'optional') {
      return await login(client, usernameOrEmail, password, signIn);
    }
    throw mapHttpStatusToError(401, 'invalid credentials', { cause: err });
  }

  let response;
  try {
    response = await client.session.axios.post<LoginSuccessResponseWire | MfaRequiredResponseWire>(
      OPAQUE_LOGIN_FINISH_PATH,
      { opaque_session: started.opaque_session, ke3 },
      client.session.signInConfig(signIn, 'user'),
    );
  } catch (err) {
    if (err instanceof AxiamError) throw err;
    // §25.2 rule 1 — this endpoint answers the same `403 mfa_setup_required`
    // as `POST /api/v1/auth/login`, and it is the same outcome here.
    const setup = mfaSetupRequired(err);
    if (setup) {
      client.session.requireLive(signIn);
      return setup;
    }

    const status = axiosStatus(err);
    if (status !== undefined) {
      throw mapHttpStatusToError(status, axiosMessage(err), { cause: err });
    }
    throw new NetworkError('OPAQUE login/finish request failed', sanitizeAxiosError(err));
  }

  if (response.status === 202) {
    client.session.requireLive(signIn);
    const wire = response.data as MfaRequiredResponseWire;
    return {
      status: 'mfa_required',
      mfaToken: wire.challenge_token,
      availableMethods: wire.available_methods,
    };
  }

  const wire = response.data as LoginSuccessResponseWire;
  client.session.requireLive(signIn);
  client.session.authenticated = true;
  client.session.adoptIdentity(wire.user);
  // CONTRACT 1.52 N4.4 (C-12): an OPAQUE login is one of the
  // session-establishing calls that REPLACES a previously-adopted device
  // credential. Without this, a client that had called authenticateDevice()
  // and then signed in with OPAQUE kept riding the stale device token on
  // every later request — installDeviceTokenInterceptor sends it
  // unconditionally whenever `deviceAccessToken` is set, regardless of what
  // new session was just established.
  client.session.deviceAccessToken = undefined;
  await client.session.onAuthenticated?.();
  const user = userInfoFromWire(wire.user);
  // §5.2 rule 1 (C-12): OPAQUE answers the identical LoginSuccessResponseWire
  // login()/verifyMfa() do, so a real organizationLevel/reachableTenantIds is
  // available here too; record it.
  recordPrincipalScope(client, user);
  return {
    status: 'authenticated',
    user,
    sessionId: wire.session_id,
    expiresIn: wire.expires_in,
  };
}

/**
 * Build a registration record for `password`, sealed against the tenant this
 * client is **acting on**.
 *
 * That is the right tenant when the record is for an account being created in
 * it — §27 `users.create`, and the reset-completion flow, which names its own
 * tenant. It is the **wrong** tenant for the caller's own password change
 * once an organization-level principal has selected another one to act on:
 * the account's credentials live where the account does. Use
 * {@link opaqueEnrollmentForSelf} there — CONTRACT.md §5.2.2 rule 2.
 *
 * This performs a `register/start` round trip, which the SRP verifier it
 * replaces did not need: OPAQUE's envelope is sealed under the server's
 * oblivious PRF, so there is no offline computation that produces a valid
 * record.
 *
 * Note the absence of an `identity` argument. The SRP version required the
 * account's canonical username, and passing an email produced a verifier no
 * login could ever satisfy. A record binds to a credential identifier the
 * server chooses, so there is nothing here to get wrong — and a later rename
 * cannot invalidate it.
 */
export async function opaqueEnrollment(
  client: AxiamClient,
  password: string,
): Promise<OpaqueEnrollment> {
  return enroll(client, password, undefined);
}

/**
 * Build a registration record for the **caller's own** new password, sealed
 * against the tenant the caller's account lives in.
 *
 * CONTRACT.md §5.2.2 rule 2. `POST /auth/password/change` and the record that
 * accompanies it are about the account, not about whatever tenant the client
 * is currently pointed at, and a record sealed against the acting tenant is
 * refused with *"the OPAQUE session was issued for a different tenant"*.
 *
 * The distinction only bites for an organization-level principal that has
 * selected another tenant to act on; for everyone else the two tenants are the
 * same value and this behaves identically to {@link opaqueEnrollment}. It is
 * still the function to call for a self-service password change, because which
 * principal is signed in is not something the call site usually knows.
 *
 * @throws NetworkError when no login has completed on this client yet — the
 * principal tenant is reported by the login response, so there is nothing to
 * seal against before then.
 */
export async function opaqueEnrollmentForSelf(
  client: AxiamClient,
  password: string,
): Promise<OpaqueEnrollment> {
  const principalTenantId = client.session.resolvedPrincipalTenantId;
  if (!principalTenantId) {
    throw new NetworkError(
      'OPAQUE: no principal tenant is known yet — sign in before building a '
      + 'registration record for your own password',
    );
  }
  return enroll(client, password, principalTenantId, client.session.pin());
}

/**
 * The shared body of the two enrolment functions; they differ only in the
 * tenant the record is sealed against.
 */
async function enroll(
  client: AxiamClient,
  password: string,
  principalTenantId: string | undefined,
  // The session the tenant was taken from, if it was.
  pin?: SessionRequestMarks,
): Promise<OpaqueEnrollment> {
  client.ensureOpen();

  const exchange = await startRegistration(password);

  const body: Record<string, string> = {
    ...client.session.buildLoginBody('', ''),
    registration_request: exchange.request,
  };
  delete body.password;
  delete body.username_or_email;
  if (principalTenantId !== undefined) {
    // Name the principal tenant by id and drop the slug: a slug that named the
    // acting tenant would otherwise out-vote the id server-side, which is the
    // exact confusion this path exists to avoid.
    body.tenant_id = principalTenantId;
    delete body.tenant_slug;
  }

  let started: RegisterStartWire;
  try {
    const response = await client.session.axios.post<RegisterStartWire>(
      OPAQUE_REGISTER_START_PATH,
      body,
      pin as AxiosRequestConfig | undefined,
    );
    started = response.data;
  } catch (err) {
    if (pin !== undefined && err instanceof AuthError) throw err;
    const status = axiosStatus(err);
    if (status === 404) {
      throw new NetworkError('this tenant does not offer OPAQUE (opaque_mode is disabled)');
    }
    if (status !== undefined) {
      throw mapHttpStatusToError(status, axiosMessage(err), { cause: err });
    }
    throw new NetworkError('OPAQUE register/start request failed', sanitizeAxiosError(err));
  }

  return {
    opaque_session: started.opaque_session,
    registration_record: exchange.finish(started.registration_response, started),
  };
}

export { OpaqueUnavailableError };
export { opaqueAvailable } from '../core/opaque.js';
