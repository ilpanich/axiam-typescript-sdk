// The session test matrix, rows 1 to 18: what a client's session holds when answers, sign-ins,
// logouts and closes arrive in every order. A real local server, so cookies travel as they do in
// production; answers are held by hand.
//
// Row 15 (a caller cancels a sign-in, logout or refresh) has no case: none of these operations
// takes an AbortSignal. Device login and client-credentials adoption hold no refresh token, so
// rows 13 and 17 have no case for them. An in-place tenant switch does not exist:
// `actingTenant()` returns another handle.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { CookieJar } from 'tough-cookie';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthError, NetworkError, Sensitive } from '../../src/core/index.js';
import { __resetOpaqueModuleForTests, __setOpaqueModuleForTests } from '../../src/core/opaque.js';
import { createOidcClient } from '../../src/node/oidc.js';
import { GrpcStatus } from '../../src/core/index.js';
import { createNodeClient, type NodeSession } from '../../src/node/session.js';
import { AxiamClient } from '../../src/rest/client.js';
import { callWithRefresh } from '../../src/grpc/callWithRefresh.js';
import type { AxiamClientOptions } from '../../src/core/index.js';

const UUID = '11111111-1111-4111-8111-111111111111';

// -- the server --------------------------------------------------------------------------------

interface Seen {
  path: string;
  method: string;
  headers: IncomingMessage['headers'];
  body: string;
}
type Answer = (res: ServerResponse, seen: Seen) => void;

let server: Server;
let base: string;
let seen: Seen[];
/** Per path: the answers for the next requests, in order; the default answer after them. */
let scripted: Map<string, (Answer | 'hold')[]>;
let held: { path: string; res: ServerResponse; seen: Seen }[];
let nextUser: string[];
/** `Max-Age` of the access cookie, when a test lets it expire. */
let accessMaxAge: number | undefined;

const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
const token = (who: string, n = 1) =>
  `${part({ alg: 'EdDSA' })}.${part({ sub: who, tenant_id: `t-${who}`, org_id: `o-${who}`, jti: `${who}-${n}` })}.sig`;

function cookies(who: string, n: number): string[] {
  const age = accessMaxAge === undefined ? '' : `; Max-Age=${accessMaxAge}`;
  return [
    `axiam_access=${token(who, n)}; Path=/; HttpOnly${age}`,
    `axiam_refresh=refresh-${who}-${n}; Path=/api/v1/auth/refresh; HttpOnly`,
    `axiam_csrf=csrf-${who}-${n}; Path=/`,
  ];
}

function send(res: ServerResponse, status: number, body?: unknown, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body));
}

const loginBody = (who: string) => ({
  user: { id: who, username: who, email: `${who}@example.test`, tenant_id: `t-${who}`, org_id: `o-${who}` },
  user_id: who,
  session_id: who,
  expires_in: 900,
  access_token: 'a',
  refresh_token: 'r',
  redirect_uri: 'https://app.example.test/',
});

const signIn: Answer = (res) => {
  const who = nextUser.shift() ?? 'b';
  send(res, 200, loginBody(who), { 'set-cookie': cookies(who, 1) });
};

/** The `who` and `n` of the refresh cookie a request carried. */
function refreshOf(request: Seen): [string, number] {
  const match = /axiam_refresh=refresh-([a-z]+)-(\d+)/.exec(request.headers.cookie ?? '');
  return match ? [match[1]!, Number(match[2])] : ['?', 0];
}

const refreshOk: Answer = (res, request) => {
  const [who, n] = refreshOf(request);
  send(res, 200, { expires_in: 900 }, { 'set-cookie': cookies(who, n + 1) });
};

/** An answer that sets another session's cookies and CSRF token: what a late one must not do. */
const stamped = (status: number, body: unknown = {}): Answer => (res) =>
  send(res, status, body, { 'set-cookie': cookies('stale', 9), 'x-csrf-token': 'csrf-stale-9' });

const SIGN_IN_PATHS = [
  '/api/v1/auth/login',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/opaque/login/finish',
  '/api/v1/auth/webauthn/authenticate/finish',
  '/api/v1/auth/webauthn/authenticate/discoverable/finish',
  '/api/v1/auth/webauthn/setup/register/finish',
  '/api/v1/auth/mfa/setup/confirm',
  '/api/v1/auth/federation/oidc/callback',
  '/api/v1/auth/federation/oauth2/callback',
  '/api/v1/auth/federation/handoff',
];

function byDefault(res: ServerResponse, request: Seen): void {
  const { path } = request;
  if (path === '/api/v1/auth/refresh') return refreshOk(res, request);
  if (path === '/api/v1/auth/logout') return send(res, 204);
  if (path === '/api/v1/auth/opaque/login/start') {
    return send(res, 200, { opaque_session: 's', ke2: 'aa', ksf: 'argon2id', memory_kib: 19456, iterations: 2, parallelism: 1, mode: 'required' });
  }
  if (path.startsWith('/api/v1/authz/check')) return send(res, 200, { allowed: true });
  if (SIGN_IN_PATHS.some((p) => path === p)) return signIn(res, request);
  send(res, 200, { items: [], total: 0, offset: 0, limit: 50 });
}

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => (body += chunk.toString()));
    req.on('end', () => {
      const request = { path: new URL(req.url!, 'http://x').pathname, method: req.method!, headers: req.headers, body };
      seen.push(request);
      const next = scripted.get(request.path)?.shift();
      if (next === 'hold') held.push({ path: request.path, res, seen: request });
      else (next ?? byDefault)(res, request);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

beforeEach(() => {
  seen = [];
  scripted = new Map();
  held = [];
  nextUser = ['a', 'b', 'c'];
  accessMaxAge = undefined;
});

afterEach(() => {
  vi.restoreAllMocks();
  __resetOpaqueModuleForTests();
  server.closeAllConnections();
});

afterAll(() => {
  server.close();
});

function script(path: string, ...answers: (Answer | 'hold')[]): void {
  scripted.set(path, answers);
}

const count = (path: string) => seen.filter((r) => r.path === path).length;

async function until(condition: () => boolean): Promise<void> {
  for (let i = 0; i < 400; i += 1) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error('the expected request did not arrive');
}

/** Wait for a held request on `path`, and answer it. */
async function arrived(path: string): Promise<(answer?: Answer) => void> {
  await until(() => held.some((h) => h.path === path));
  const [entry] = held.splice(
    held.findIndex((h) => h.path === path),
    1,
  );
  return (answer) => (answer ?? byDefault)(entry!.res, entry!.seen);
}

const settle = (promise: Promise<unknown>): Promise<unknown> =>
  promise.then(
    () => 'resolved',
    (err: unknown) => err,
  );

// -- the client ----------------------------------------------------------------------------------

function client(options: Partial<AxiamClientOptions> = {}): AxiamClient {
  return createNodeClient({ baseUrl: base, tenantSlug: 'acme', orgSlug: 'acme-org', ...options });
}

async function signedIn(options: Partial<AxiamClient> | Partial<AxiamClientOptions> = {}): Promise<AxiamClient> {
  const c = client(options as Partial<AxiamClientOptions>);
  await c.login('a@example.test', 'pw');
  return c;
}

async function jarOf(c: AxiamClient): Promise<Record<string, string>> {
  const session = c.session as NodeSession;
  const out: Record<string, string> = {};
  const access = session.tokenManager.cachedAccessToken()?.expose();
  if (access) out.cached = access;
  const refresh = await session.tokenManager.refreshTokenValue();
  if (refresh) out.refresh = refresh.expose();
  if (session.csrfToken) out.csrf = session.csrfToken;
  return out;
}

const sessionOf = (who: string, n = 1) => ({ cached: token(who, n), refresh: `refresh-${who}-${n}`, csrf: `csrf-${who}-${n}` });

/** The cookies the client sends with its next call are those of `who`. */
async function assertHolds(c: AxiamClient, who: string, n = 1): Promise<void> {
  expect(await jarOf(c)).toEqual(sessionOf(who, n));
  await c.checkAccess({ action: 'read', resourceId: 'r' });
  const last = seen.at(-1)!.headers;
  expect(last.cookie).toContain(token(who, n));
  expect(last['x-csrf-token']).toBe(`csrf-${who}-${n}`);
}

async function assertHoldsNothing(c: AxiamClient): Promise<void> {
  expect(await jarOf(c)).toEqual({});
  expect(c.session.authenticated).toBe(false);
  const before = seen.length;
  await expect(c.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
  await expect(c.mfaEnroll()).rejects.toBeInstanceOf(AuthError);
  await expect(c.listMyProviderLinks()).rejects.toBeInstanceOf(AuthError);
  await expect(c.resendOwnVerification()).rejects.toBeInstanceOf(AuthError);
  await expect(c.users.list()).rejects.toBeInstanceOf(AuthError);
  await expect(c.refresh()).rejects.toBeInstanceOf(AuthError);
  expect(seen.length).toBe(before);
}

// -- rows 1 to 3 ---------------------------------------------------------------------------------

describe('row 1: a late refresh answer after another login', () => {
  it.each([200, 401])('answered %i changes nothing', async (status) => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const waiters = [settle(c.refresh()), settle(c.refresh())];
    const answer = await arrived('/api/v1/auth/refresh');
    await c.login('b@example.test', 'pw');
    answer(status === 200 ? undefined : (res) => send(res, 401, {}));

    for (const outcome of await Promise.all(waiters)) expect(outcome).toBeInstanceOf(AuthError);
    await assertHolds(c, 'b');
  });
});

describe('row 2: a refresh not yet sent', () => {
  it('never goes out with the next session\'s refresh cookie', async () => {
    const c = await signedIn();
    const read = CookieJar.prototype.getCookieString;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let reading = false;
    vi.spyOn(CookieJar.prototype, 'getCookieString').mockImplementationOnce(async function (this: CookieJar, url: string) {
      const value = await (read as (u: string) => Promise<string>).call(this, url);
      reading = true;
      await gate;
      return value;
    } as never);
    const refresh = settle(c.refresh());
    await until(() => reading);
    await c.login('b@example.test', 'pw');
    release();

    expect(await refresh).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(0);
    await assertHolds(c, 'b');
  });
});

describe('row 3: logout or close overtakes a refresh', () => {
  it.each(['logout', 'close'] as const)('%s with the refresh on the wire', async (end) => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const waiter = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    answer();
    await ending;

    expect(await waiter).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(await jarOf(c)).toEqual({});
    await expect(c.refresh()).rejects.toThrow();
    expect(count('/api/v1/auth/refresh')).toBe(1);
  });

  it.each(['logout', 'close'] as const)('%s with the refresh not yet sent', async (end) => {
    const c = await signedIn();
    const refresh = settle(c.refresh());
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    await ending;

    expect(await refresh).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(0);
    expect(await jarOf(c)).toEqual({});
  });
});

// -- rows 4 and 5 --------------------------------------------------------------------------------

const CALLS: [string, string, (c: AxiamClient) => Promise<unknown>][] = [
  ['authz', '/api/v1/authz/check', (c) => c.checkAccess({ action: 'read', resourceId: 'r' })],
  ['management', '/api/v1/users', (c) => c.users.list()],
  ['account', '/api/v1/auth/mfa/enroll', (c) => c.mfaEnroll()],
];

describe.each(CALLS)('rows 4 and 5: %s', (_name, path, call) => {
  it('an old 401 is neither refreshed nor replayed', async () => {
    const c = await signedIn();
    script(path, 'hold');
    const outcome = settle(call(c));
    const answer = await arrived(path);
    await c.login('b@example.test', 'pw');
    answer((res) => send(res, 401, {}));

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count(path)).toBe(1);
    expect(count('/api/v1/auth/refresh')).toBe(0);
    await assertHolds(c, 'b');
  });

  it('a login between the refresh and the replay stops the replay', async () => {
    const c = await signedIn();
    script(path, (res) => send(res, 401, {}));
    const refresh = c.session.refreshShared.bind(c.session);
    vi.spyOn(c.session, 'refreshShared').mockImplementation(async (headers) => {
      await refresh(headers);
      await c.login('b@example.test', 'pw');
    });

    expect(await settle(call(c))).toBeInstanceOf(AuthError);
    expect(count(path)).toBe(1);
    await assertHolds(c, 'b');
  });
});

// -- row 6 ---------------------------------------------------------------------------------------

const LOGOUT_ANSWERS: [string, Answer | undefined][] = [
  ['204', (res) => send(res, 204)],
  ['204 clearing', (res) => send(res, 204, undefined, { 'set-cookie': ['axiam_access=; Path=/; Max-Age=0', 'axiam_csrf=; Path=/; Max-Age=0'] })],
  ['204 setting', stamped(204)],
  ['500', stamped(500)],
  ['401', stamped(401)],
  ['timeout', undefined],
];

describe('row 6: a logout answered after another login', () => {
  it.each(LOGOUT_ANSWERS)('%s leaves the new session alone', async (_name, answer) => {
    const c = await signedIn({ requestTimeoutMs: 400 });
    script('/api/v1/auth/logout', 'hold');
    script('/api/v1/auth/refresh', (res) => send(res, 401, {}));
    const ending = settle(c.logout());
    const respond = await arrived('/api/v1/auth/logout');
    await c.login('b@example.test', 'pw');
    if (answer) respond(answer);
    await ending;

    await assertHolds(c, 'b');
  });
});

// -- row 7 ---------------------------------------------------------------------------------------

describe('row 7: after a logout of an expired session', () => {
  it.each(['204', '500', 'timeout'])('%s: nothing is held, and nothing goes out', async (kind) => {
    accessMaxAge = 1;
    const c = await signedIn({ requestTimeoutMs: 400 });
    await new Promise((resolve) => setTimeout(resolve, 1100));
    script('/api/v1/auth/logout', kind === 'timeout' ? 'hold' : (res) => send(res, Number(kind)));
    await settle(c.logout());

    await assertHoldsNothing(c);
  });
});

// -- every kind of sign-in -----------------------------------------------------------------------

/** A `ke2` whose envelope the stand-in OPAQUE module cannot open. */
const FAILING_KE2 = 'ff';

function installOpaque(): void {
  __setOpaqueModuleForTests({
    default: vi.fn(async () => undefined),
    opaqueAvailable: () => true,
    OpaqueKsf: { argon2id: () => ({ kind: 'argon2id' }), scrypt: () => ({ kind: 'scrypt' }) },
    OpaqueLogin: class {
      ke1 = 'aa'.repeat(96);
      finish(_password: string, ke2: string) {
        if (ke2 === FAILING_KE2) throw new Error('the envelope does not open');
        return { ke3: 'bb'.repeat(64), sessionKey: 'cc'.repeat(64), exportKey: 'dd'.repeat(64) };
      }
    },
    OpaqueRegistration: class {
      request = 'ee';
      finish() {
        return { record: 'ff', exportKey: 'dd' };
      }
    },
  } as never);
}

const oidc = (c: AxiamClient) => createOidcClient(c.session as NodeSession, { clientId: 'app' });
const assertion = {
  id: 'i',
  rawId: 'i',
  type: 'public-key' as const,
  response: { clientDataJSON: 'a', authenticatorData: 'a', signature: 'a', attestationObject: 'a' },
  clientExtensionResults: {},
};

const SIGN_INS: [string, (c: AxiamClient) => Promise<unknown>][] = [
  ['login', (c) => c.login('b@example.test', 'pw')],
  ['verifyMfa', (c) => c.verifyMfa('t', '000000')],
  ['loginOpaque', (c) => (installOpaque(), c.loginOpaque('b@example.test', 'pw'))],
  ['webauthnAuthenticate', (c) => c.webauthnAuthenticateFinish('s', assertion as never)],
  ['webauthnDiscoverable', (c) => c.webauthnDiscoverableFinish('s', assertion as never)],
  ['webauthnSetupRegister', (c) => c.webauthnSetupRegisterFinish('s', 't', 'key', assertion as never)],
  ['mfaSetupConfirm', (c) => c.mfaSetupConfirm('s', '000000')],
  ['ssoComplete', (c) => oidc(c).ssoComplete({ state: 's', code: 'c' })],
  ['ssoCompleteOauth2', (c) => oidc(c).ssoCompleteOauth2({ state: 's', code: 'c' })],
  ['ssoCompleteHandoff', (c) => oidc(c).ssoCompleteHandoff({ code: 'c' })],
];

const pathOf = (): string => seen.find((r) => SIGN_IN_PATHS.includes(r.path))!.path;

/** Start `run` with its final request held, and hand back the answer to give it. */
async function heldSignIn(c: AxiamClient, run: (c: AxiamClient) => Promise<unknown>) {
  for (const path of SIGN_IN_PATHS) script(path, 'hold');
  const outcome = settle(run(c));
  await until(() => held.length > 0);
  const entry = held.pop()!;
  scripted.clear();
  return { outcome, answer: () => signIn(entry.res, entry.seen) };
}

describe.each(SIGN_INS)('row 8: %s', (_name, run) => {
  it.each(['logout', 'close'] as const)('a %s while it is in flight: it signs nobody in', async (end) => {
    nextUser = ['b'];
    const c = client();
    const { outcome, answer } = await heldSignIn(c, run);
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    answer();
    await ending;

    expect(await outcome).toBeInstanceOf(Error);
    expect(await outcome).not.toBe('resolved');
    expect(c.session.authenticated).toBe(false);
    expect(await jarOf(c)).toEqual({});
    expect(pathOf()).toBeDefined();
  });
});

// -- row 9 ---------------------------------------------------------------------------------------

describe('row 9: a second login that yields no session', () => {
  it.each<[string, Answer]>([
    ['an undecodable body', (res) => send(res, 200, '{not json', { 'set-cookie': cookies('b', 1) })],
    ['a body without a user', (res) => send(res, 200, {}, { 'set-cookie': cookies('b', 1) })],
    ['an MFA challenge', (res) => send(res, 202, { mfa_required: true, challenge_token: 'c', available_methods: ['totp'] }, { 'set-cookie': cookies('b', 1) })],
    ['no access cookie', (res) => send(res, 200, loginBody('b'), { 'set-cookie': ['axiam_refresh=refresh-b-1; Path=/api/v1/auth/refresh'] })],
    ['a 500 that sets cookies', stamped(500)],
  ])('%s leaves the first session whole', async (_name, answer) => {
    const c = await signedIn();
    // The answers of a failed sign-in are not stored either.
    script('/api/v1/auth/login', answer);
    await settle(c.login('b@example.test', 'pw'));

    await assertHolds(c, 'a');
  });
});

// -- row 10 --------------------------------------------------------------------------------------

const LATE: [string, string, (c: AxiamClient) => Promise<unknown>][] = [
  ['management', '/api/v1/users', (c) => c.users.list()],
  ['account', '/api/v1/users/me/resend-verification', (c) => c.resendOwnVerification()],
  ['mfa', '/api/v1/auth/mfa/enroll', (c) => c.mfaEnroll()],
  ['webauthn', '/api/v1/auth/webauthn/register/start', (c) => c.webauthnRegisterStart()],
  ['linking', '/api/v1/users/me/federation-links', (c) => c.listMyProviderLinks()],
  ['authz', '/api/v1/authz/check', (c) => c.checkAccess({ action: 'x', resourceId: 'y' })],
];

describe.each(LATE)('row 10: a late %s answer', (_name, path, call) => {
  it.each([200, 500])('with status %i sets nothing', async (status) => {
    const c = await signedIn({ retryEnabled: false } as never);
    script(path, 'hold');
    const outcome = settle(call(c));
    const answer = await arrived(path);
    await c.login('b@example.test', 'pw');
    answer(stamped(status, { allowed: true, items: [], total: 0, offset: 0 }));
    await outcome;

    await assertHolds(c, 'b');
  });
});

// -- row 11 --------------------------------------------------------------------------------------

describe('row 11: the decision memo', () => {
  const check = { action: 'read', resourceId: 'r' };
  const byCookie: Answer = (res, request) => send(res, 200, { allowed: (request.headers.cookie ?? '').includes(token('a')) });
  const memoed = () => signedIn({ decisionMemoTtlMs: 5000 });

  it('a check of the first user that completes after the second signed in is not kept', async () => {
    const c = await memoed();
    script('/api/v1/authz/check', 'hold', byCookie);
    const first = c.checkAccess(check);
    const answer = await arrived('/api/v1/authz/check');
    await c.login('b@example.test', 'pw');
    answer(byCookie);
    await first;

    expect((await c.checkAccess(check)).allowed).toBe(false);
  });

  it('a check that completes while the second login is in flight is dropped at its adoption', async () => {
    const c = await memoed();
    script('/api/v1/authz/check', 'hold', byCookie);
    script('/api/v1/auth/login', 'hold');
    const first = c.checkAccess(check);
    const answer = await arrived('/api/v1/authz/check');
    const login = c.login('b@example.test', 'pw');
    const complete = await arrived('/api/v1/auth/login');
    answer(byCookie);
    await first;
    complete(signIn);
    await login;

    expect((await c.checkAccess(check)).allowed).toBe(false);
  });

  it('a successful refresh clears it too', async () => {
    const c = await memoed();
    script('/api/v1/auth/refresh', 'hold');
    const refresh = c.refresh();
    const answer = await arrived('/api/v1/auth/refresh');
    await c.checkAccess(check);
    answer();
    await refresh;
    await c.checkAccess(check);

    expect(count('/api/v1/authz/check')).toBe(2);
  });
});

// -- row 12 --------------------------------------------------------------------------------------

describe('row 12: an operation of several requests', () => {
  const user = { id: UUID, username: 'u', email: 'u@example.test', status: 'Active', tenant_id: UUID };
  const page = (offset: number, total: number): Answer => (res) => send(res, 200, { items: [user], total, offset, limit: 1 });

  it.each(['login', 'logout'] as const)('listAll stops at a %s between two pages', async (change) => {
    const c = await signedIn();
    script('/api/v1/users', 'hold', page(1, 2));
    const walk = settle(c.users.listAll({ limit: 1 }));
    const answer = await arrived('/api/v1/users');
    if (change === 'login') await c.login('b@example.test', 'pw');
    else await c.logout();
    answer(page(0, 2));

    expect(await walk).toBeInstanceOf(AuthError);
    expect(count('/api/v1/users')).toBe(1);
  });

  it.each(['plan', 'apply'] as const)('manifest %s stops at a login between two requests', async (operation) => {
    const c = await signedIn();
    script('/api/v1/resources', 'hold');
    const run = settle(c.manifest[operation]({ users: [], resources: [{ key: 'k', name: 'r', resourceType: 'x' }] } as never));
    const answer = await arrived('/api/v1/resources');
    await c.login('b@example.test', 'pw');
    const before = seen.length;
    answer();

    expect(await run).toBeInstanceOf(AuthError);
    expect(seen.length).toBe(before);
  });
});

// -- row 13 --------------------------------------------------------------------------------------

describe.each(SIGN_INS)('row 13: %s', (_name, run) => {
  it('refreshes once the access cookie has expired, with its tenant and organization', async () => {
    nextUser = ['b'];
    accessMaxAge = 1;
    const c = client();
    await run(c);
    await new Promise((resolve) => setTimeout(resolve, 1100));
    accessMaxAge = undefined;
    await c.refresh();

    const request = seen.find((r) => r.path === '/api/v1/auth/refresh')!;
    expect(JSON.parse(request.body)).toEqual({ tenant_id: 't-b', org_id: 'o-b' });
    expect(request.headers.cookie).toContain('axiam_refresh=refresh-b-1');
    await assertHolds(c, 'b', 2);
  });
});

// -- row 14 --------------------------------------------------------------------------------------

/** Headers, then nothing, or one byte now and then: no single read times out. */
const stalls = (trickle: boolean): Answer => (res) => {
  res.writeHead(200, { 'content-type': 'application/json', 'content-length': '1000' });
  res.flushHeaders();
  res.write('{');
  if (trickle) {
    const timer = setInterval(() => res.write(' '), 50);
    res.on('close', () => clearInterval(timer));
  }
};

describe.each([
  ['a silent body', false],
  ['a trickling body', true],
])('row 14: %s', (_name, trickle) => {
  const within = async (promise: Promise<unknown>): Promise<unknown> => {
    const started = Date.now();
    const outcome = await settle(promise);
    expect(Date.now() - started).toBeLessThan(2000);
    return outcome;
  };

  it('does not hold a login open', async () => {
    const c = await signedIn({ requestTimeoutMs: 300 });
    script('/api/v1/auth/login', stalls(trickle));
    expect(await within(c.login('b@example.test', 'pw'))).toBeInstanceOf(Error);
    await assertHolds(c, 'a');
  });

  it('does not hold a refresh or its waiters open', async () => {
    const c = await signedIn({ requestTimeoutMs: 300 });
    script('/api/v1/auth/refresh', stalls(trickle));
    const first = c.refresh();
    const second = c.refresh();
    for (const outcome of await Promise.all([within(first), within(second)])) expect(outcome).toBeInstanceOf(Error);
    await c.refresh();
    await assertHolds(c, 'a', 2);
  });

  it('does not hold a logout open, and the client is cleared', async () => {
    const c = await signedIn({ requestTimeoutMs: 300 });
    script('/api/v1/auth/logout', stalls(trickle));
    await within(c.logout());
    await assertHoldsNothing(c);
  });
});

// -- row 16 --------------------------------------------------------------------------------------

describe('row 16: no settled refresh result is reused', () => {
  it('after a refused refresh, a later call neither loops nor reuses it', async () => {
    const c = await signedIn();
    script('/api/v1/authz/check', (res) => send(res, 401, {}), (res) => send(res, 401, {}));
    script('/api/v1/auth/refresh', (res) => send(res, 401, {}), (res) => send(res, 401, {}));

    await expect(c.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
    await expect(c.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(1);
    await expect(c.refresh()).rejects.toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(2);
  });

  it('after a discarded refresh, the next one goes out', async () => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const stale = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    await c.login('b@example.test', 'pw');
    await c.refresh();
    answer();
    await stale;

    expect(count('/api/v1/auth/refresh')).toBe(2);
    await assertHolds(c, 'b', 2);
  });
});

// -- row 17 --------------------------------------------------------------------------------------

describe('row 17: logout once the access cookie has expired', () => {
  async function expired(): Promise<AxiamClient> {
    accessMaxAge = 1;
    const c = await signedIn();
    accessMaxAge = undefined;
    await new Promise((resolve) => setTimeout(resolve, 1100));
    return c;
  }

  const paths = () => seen.slice(1).map((r) => r.path);

  it('refreshes once and logs out with the new token', async () => {
    const c = await expired();
    await c.logout();

    expect(paths()).toEqual(['/api/v1/auth/refresh', '/api/v1/auth/logout']);
    expect(seen[1]!.headers.cookie).toContain('axiam_refresh=refresh-a-1');
    expect(seen[1]!.headers['x-csrf-token']).toBe('csrf-a-1');
    expect(seen[2]!.headers.cookie).toContain(token('a', 2));
    expect(seen[2]!.headers['x-csrf-token']).toBe('csrf-a-2');
    await assertHoldsNothing(c);
  });

  // A refused refresh does not prove that the session is over (§9 rule 9, contract 1.75).
  it('reports a refused refresh and sends no logout', async () => {
    const c = await expired();
    script('/api/v1/auth/refresh', (res) => send(res, 401, {}));
    await expect(c.logout()).rejects.toBeInstanceOf(AuthError);

    expect(paths()).toEqual(['/api/v1/auth/refresh']);
    await assertHoldsNothing(c);
  });

  it('reports a failed refresh: the session may still be live', async () => {
    const c = await expired();
    script('/api/v1/auth/refresh', (res) => send(res, 500, {}));
    await expect(c.logout()).rejects.toThrow();

    expect(paths()).toEqual(['/api/v1/auth/refresh']);
    await assertHoldsNothing(c);
  });

  it('refreshes and retries once when the logout is answered 401', async () => {
    const c = await signedIn();
    script('/api/v1/auth/logout', (res) => send(res, 401, {}), (res) => send(res, 401, {}));
    await expect(c.logout()).rejects.toBeInstanceOf(AuthError);

    expect(paths()).toEqual(['/api/v1/auth/logout', '/api/v1/auth/refresh', '/api/v1/auth/logout']);
  });

  it.each([200, 202, 302])('a logout answered %i is not a success', async (status) => {
    const c = await signedIn();
    script('/api/v1/auth/logout', (res) => send(res, status, {}, { location: '/elsewhere' }));
    await expect(c.logout()).rejects.toBeInstanceOf(NetworkError);

    expect(paths()).toEqual(['/api/v1/auth/logout']);
    await assertHoldsNothing(c);
  });

  it.each([200, 401, 500])('waits for a refresh on the wire and uses its %i', async (status) => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const ending = settle(c.logout());
    expect(await jarOf(c)).toEqual({});
    answer(status === 200 ? undefined : (res) => send(res, status, {}));
    const outcome = await ending;
    await refresh;

    expect(count('/api/v1/auth/refresh')).toBe(1);
    if (status === 200) {
      expect(outcome).toBe('resolved');
      expect(seen.at(-1)!.headers.cookie).toContain(token('a', 2));
    } else {
      // The access token is still held, so the session is ended with it all the same.
      expect(outcome).toBe('resolved');
      expect(count('/api/v1/auth/logout')).toBe(1);
      expect(seen.at(-1)!.headers.cookie).toContain(token('a', 1));
    }
  });

  it.each([401, 500])('a refresh on the wire answered %i, then the logout 401: a failure', async (status) => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    script('/api/v1/auth/logout', (res) => send(res, 401, {}));
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const ending = settle(c.logout());
    answer((res) => send(res, status, {}));

    expect(await ending).toBeInstanceOf(Error);
    await refresh;
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(count('/api/v1/auth/logout')).toBe(1);
  });

  it.each([401, 500])('reports an in-flight refresh answered %i once the access token has expired', async (status) => {
    const c = await expired();
    script('/api/v1/auth/refresh', 'hold');
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const ending = settle(c.logout());
    answer((res) => send(res, status, {}));

    expect(await ending).toBeInstanceOf(Error);
    await refresh;
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(count('/api/v1/auth/logout')).toBe(0);
  });
});

// -- row 18 --------------------------------------------------------------------------------------

const RETRIED: [string, string, (c: AxiamClient) => Promise<unknown>][] = [
  ['authz', '/api/v1/authz/check', (c) => c.checkAccess({ action: 'read', resourceId: 'r' })],
  ['batch', '/api/v1/authz/check/batch', (c) => c.batchCheck([{ action: 'read', resourceId: 'r' }])],
  ['management', '/api/v1/users', (c) => c.users.list()],
];

describe.each(RETRIED)('row 18: a waiting %s retry', (_name, path, call) => {
  const transient: [string, Answer][] = [
    ['429', (res) => send(res, 429, {})],
    ['503', (res) => send(res, 503, {})],
    ['network error', (res) => res.socket!.destroy()],
  ];

  for (const [kind, answer] of transient) {
    it.each(['login', 'logout', 'close'] as const)(`after a ${kind} is abandoned by a %s`, async (change) => {
      const c = await signedIn();
      script(path, answer);
      // The change completes while the retry policy waits.
      const options = c.retryOptions.bind(c);
      let waited = false;
      vi.spyOn(c, 'retryOptions').mockImplementation((operation) => ({
        ...options(operation),
        sleepFn: async () => {
          waited = true;
          if (change === 'login') await c.login('b@example.test', 'pw');
          else if (change === 'logout') await c.logout();
          else c.close();
        },
      }));

      expect(await settle(call(c))).toBeInstanceOf(AuthError);
      expect(waited).toBe(true);
      expect(count(path)).toBe(1);
    });
  }
});

describe('row 18: polling loops', () => {
  const configuration = {
    issuer: 'https://issuer.example.test',
    token_endpoint: '',
    device_authorization_endpoint: '',
    backchannel_authentication_endpoint: '',
  };

  it.each(['device', 'ciba'])('a %s poll stops once the client is closed', async (kind) => {
    const c = await signedIn();
    const provider = createOidcClient(c.session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
    const clock = { now: () => 0, sleep: async () => c.close() };
    const document = {
      ...configuration,
      token_endpoint: `${base}/oauth2/token`,
      device_authorization_endpoint: `${base}/oauth2/device_authorization`,
    };
    script('/oauth2/device_authorization', (res) =>
      send(res, 200, { device_code: 'd', user_code: 'u', verification_uri: 'https://v', expires_in: 60, interval: 1 }),
    );
    const run =
      kind === 'device'
        ? provider.deviceLogin({ configuration: document as never, tenantId: UUID, onUserCode: () => undefined, clock })
        : provider.cibaAwait(
            { authReqId: new Sensitive('r'), expiresIn: 60, interval: 1, receivedAt: 0 } as never,
            { configuration: document as never, tenantId: UUID, clock },
          );

    await expect(run).rejects.toBeInstanceOf(AuthError);
    expect(count('/oauth2/token')).toBe(0);
  });
});

describe.each(['device', 'ciba'])('row 18: a %s poll acts for the session it began under', (kind) => {
  const run = async (when: 'waiting' | 'answered', change: 'login' | 'logout' | 'close') => {
    const c = await signedIn();
    const provider = createOidcClient(c.session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
    let done = false;
    let waits = 0;
    const once = async () => {
      if (done) return;
      done = true;
      if (change === 'login') await c.login('b@example.test', 'pw');
      else if (change === 'logout') await c.logout();
      else c.close();
    };
    const clock = {
      now: () => 0,
      sleep: async () => {
        waits += 1;
        if (waits > 4) throw new Error('the poll goes on');
        if (when === 'waiting') await once();
      },
    };
    const document = {
      issuer: 'https://issuer.example.test',
      token_endpoint: `${base}/oauth2/token`,
      device_authorization_endpoint: `${base}/oauth2/device_authorization`,
    };
    script('/oauth2/device_authorization', (res) =>
      send(res, 200, { device_code: 'd', user_code: 'u', verification_uri: 'https://v', expires_in: 60, interval: 1 }),
    );
    if (when === 'answered') script('/oauth2/token', 'hold');
    else script('/oauth2/token', (res) => send(res, 400, { error: 'authorization_pending' }));
    const outcome = settle(
      kind === 'device'
        ? provider.deviceLogin({ configuration: document as never, tenantId: UUID, onUserCode: () => undefined, clock })
        : provider.cibaAwait({ authReqId: new Sensitive('r'), expiresIn: 60, interval: 1, receivedAt: 0 } as never, {
            configuration: document as never,
            tenantId: UUID,
            clock,
          }),
    );
    if (when === 'answered') {
      const answer = await arrived('/oauth2/token');
      await once();
      answer((res) => send(res, 200, { access_token: 'late', token_type: 'Bearer', expires_in: 900 }));
    }

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count('/oauth2/token')).toBe(when === 'waiting' ? 0 : 1);
  };

  it.each(['login', 'logout', 'close'] as const)('%s while it waits', (change) => run('waiting', change));
  it.each(['login', 'logout', 'close'] as const)('%s before its answer', (change) => run('answered', change));
});

// -- gRPC and the browser persona ----------------------------------------------------------------

describe('gRPC', () => {
  it.each(['logout', 'close'] as const)('sends nothing after a %s', async (end) => {
    const c = await signedIn();
    if (end === 'logout') await c.logout();
    else c.close();
    const call = vi.fn(async () => 'sent');

    await expect(callWithRefresh(c.session as NodeSession, call)).rejects.toBeInstanceOf(AuthError);
    expect(call).not.toHaveBeenCalled();
  });
});

describe('the browser persona (no jar: the platform owns the cookies)', () => {
  const browser = () => new AxiamClient({ baseUrl: base, tenantId: UUID, orgId: UUID });
  const signedInBrowser = async () => {
    const c = browser();
    await c.login('a@example.test', 'pw');
    return c;
  };
  const check = { action: 'read', resourceId: 'r' };

  it('rows 4: an old 401 is neither refreshed nor replayed', async () => {
    const c = await signedInBrowser();
    script('/api/v1/authz/check', 'hold');
    const outcome = settle(c.checkAccess(check));
    const answer = await arrived('/api/v1/authz/check');
    await c.login('b@example.test', 'pw');
    answer((res) => send(res, 401, {}));

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(0);
    expect(c.session.authenticated).toBe(true);
  });

  it('row 6: a late logout answer leaves the new sign-in', async () => {
    const c = await signedInBrowser();
    script('/api/v1/auth/logout', 'hold');
    const ending = settle(c.logout());
    const answer = await arrived('/api/v1/auth/logout');
    await c.login('b@example.test', 'pw');
    answer((res) => send(res, 401, {}));

    expect(await ending).toBeInstanceOf(AuthError);
    // Neither the refresh nor a second logout: they would carry the new session's cookies.
    expect(count('/api/v1/auth/refresh')).toBe(0);
    expect(count('/api/v1/auth/logout')).toBe(1);
    expect(c.session.authenticated).toBe(true);
    await c.checkAccess(check);
  });

  it.each(['logout', 'close'] as const)('row 8: a %s while a login is in flight', async (end) => {
    const c = browser();
    script('/api/v1/auth/login', 'hold');
    const login = settle(c.login('a@example.test', 'pw'));
    const answer = await arrived('/api/v1/auth/login');
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    answer(signIn);
    await ending;

    expect(await login).toBeInstanceOf(Error);
    expect(c.session.authenticated).toBe(false);
  });

  it('row 7: after a logout nothing goes out', async () => {
    const c = await signedInBrowser();
    await c.logout();
    const before = seen.length;

    await expect(c.checkAccess(check)).rejects.toBeInstanceOf(AuthError);
    await expect(c.mfaEnroll()).rejects.toBeInstanceOf(AuthError);
    await expect(c.refresh()).rejects.toBeInstanceOf(AuthError);
    expect(seen.length).toBe(before);
  });

  it.each([
    [200, 'resolved'],
    [401, 'error'],
    [500, 'error'],
  ])('row 17: logout answered 401, refresh answered %i', async (status, expected) => {
    const c = await signedInBrowser();
    script('/api/v1/auth/logout', (res) => send(res, 401, {}));
    script('/api/v1/auth/refresh', (res) => send(res, status, {}));
    const outcome = await settle(c.logout());

    expect(outcome === 'resolved' ? 'resolved' : 'error').toBe(expected);
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(count('/api/v1/auth/logout')).toBe(status === 200 ? 2 : 1);
    expect(c.session.authenticated).toBe(false);
  });

  it.each([200, 401, 500])('row 17: logout waits for the refresh on the wire (%i) and does not send a second one', async (status) => {
    const c = await signedInBrowser();
    script('/api/v1/auth/refresh', 'hold');
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const ending = settle(c.logout());
    answer((res) => send(res, status, {}));

    expect(await ending).toBe('resolved');
    await refresh;
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(count('/api/v1/auth/logout')).toBe(1);
  });
});

// -- adopting a bearer credential is a login ----------------------------------------------------

const ccToken: Answer = (res) => send(res, 200, { access_token: 'cc-token', token_type: 'Bearer', expires_in: 900 });

function adopt(c: AxiamClient): Promise<unknown> {
  const provider = createOidcClient(c.session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
  return provider.loginClientCredentials({
    adoptAsCredential: true,
    tenantId: UUID,
    configuration: { issuer: 'https://issuer.example.test', token_endpoint: `${base}/oauth2/token` } as never,
  });
}

/** The headers of the next management call. */
async function nextCall(c: AxiamClient) {
  await c.users.list();
  return seen.at(-1)!.headers;
}

// -- a sign-in request carries nothing of the session before it (§9 rule 10) --------------------

const deviceToken = (c: AxiamClient) =>
  c.session.changeCredentials(async (signIn) => c.session.adoptBearer(signIn, new Sensitive('device-token')));

describe.each(SIGN_INS)('the request of a sign-in: %s', (_name, run) => {
  it.each([
    ['a password login', async () => undefined],
    ['an adopted client-credentials token', (c: AxiamClient) => (script('/oauth2/token', ccToken), adopt(c))],
    ['an adopted device token', deviceToken],
  ])('after %s it carries no credential of the earlier session', async (_before, change) => {
    const c = await signedIn();
    await change(c);
    seen = [];
    await run(c);

    expect(seen.map((r) => r.path)).toContain(pathOf());
    // Every request of it: OPAQUE makes two.
    for (const { headers } of seen) {
      expect(headers.authorization).toBeUndefined();
      expect(headers.cookie ?? '').not.toMatch(/axiam_(access|refresh|csrf)=/);
      expect(headers['x-csrf-token']).toBeUndefined();
    }
  });
});

it('a sign-in still carries the federation binding cookie', async () => {
  const c = await signedIn();
  script('/api/v1/auth/federation/oauth2/start', (res) =>
    send(res, 200, { authorization_url: 'https://idp.example.test/', state: 's' }, {
      'set-cookie': 'axiam_fed_bind=bound; HttpOnly; SameSite=Strict; Path=/',
    }),
  );
  await oidc(c).ssoStartOauth2({ federationConfigId: 'f', redirectUri: 'https://app.example.test/cb' });
  seen = [];
  await oidc(c).ssoCompleteOauth2({ state: 's', code: 'c' });
  expect(seen[0].headers.cookie).toBe('axiam_fed_bind=bound');
});

describe('adopting a bearer credential', () => {
  it.each([
    ['logout', (c: AxiamClient) => settle(c.logout())],
    ['close', async (c: AxiamClient) => c.close()],
    ['a later login', (c: AxiamClient) => c.login('b@example.test', 'pw')],
  ])('a device token goes out alone, and no more after %s', async (_end, end) => {
    const c = await signedIn();
    await deviceToken(c);
    const headers = await nextCall(c);
    expect(headers.authorization).toBe('Bearer device-token');
    expect(headers.cookie ?? '').not.toContain('axiam_');
    expect(headers['x-csrf-token']).toBeUndefined();

    seen = [];
    await end(c);
    await settle(c.users.list());
    expect(seen.map((r) => r.headers.authorization).filter(Boolean)).toEqual([]);
  });

  it('leaves nothing of the earlier session beside it', async () => {
    const c = await signedIn();
    script('/oauth2/token', ccToken);
    await adopt(c);

    const headers = await nextCall(c);
    expect(headers.authorization).toBe('Bearer cc-token');
    expect(headers.cookie ?? '').not.toContain('axiam_');
    expect(headers['x-csrf-token']).toBeUndefined();
    expect(await jarOf(c)).toEqual({});
    expect(c.session.resolvedPrincipalTenantId).toBeUndefined();
  });

  it.each(['logout', 'close'] as const)('is cleared by %s', async (end) => {
    const c = await signedIn();
    script('/oauth2/token', ccToken);
    await adopt(c);
    if (end === 'logout') await settle(c.logout());
    else c.close();

    const before = seen.length;
    await expect(c.users.list()).rejects.toBeInstanceOf(Error);
    expect(seen.length).toBe(before);
  });

  it('is cleared by a later login', async () => {
    const c = client();
    script('/oauth2/token', ccToken);
    await adopt(c);
    await c.login('b@example.test', 'pw');
    nextUser = [];

    expect((await nextCall(c)).authorization).toBeUndefined();
    await assertHolds(c, 'a');
  });

  it('works after a logout', async () => {
    const c = await signedIn();
    await c.logout();
    script('/oauth2/token', ccToken);
    await adopt(c);

    expect((await nextCall(c)).authorization).toBe('Bearer cc-token');
  });

  it.each(['logout', 'close'] as const)('row 8: a %s while the token request is in flight', async (end) => {
    const c = client();
    script('/oauth2/token', 'hold');
    const outcome = settle(adopt(c));
    const answer = await arrived('/oauth2/token');
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    answer(ccToken);
    await ending;

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(c.session.authenticated).toBe(false);
  });
});

// -- sign-ins are ordered by their start ---------------------------------------------------------

describe.each(SIGN_INS)('order of sign-ins: %s', (_name, run) => {
  it('is not adopted once a later-started login was', async () => {
    nextUser = [];
    const c = client();
    for (const path of SIGN_IN_PATHS) script(path, 'hold');
    const outcome = settle(run(c));
    await until(() => held.length > 0);
    const entry = held.pop()!;
    scripted.clear();
    nextUser = ['c', 'b'];
    await c.login('c@example.test', 'pw');
    signIn(entry.res, entry.seen);

    expect(await outcome).toBeInstanceOf(AuthError);
    await assertHolds(c, 'c');
  });
});

describe('order of sign-ins', () => {
  it('a challenge that arrives after a later login was adopted changes nothing', async () => {
    const c = client();
    script('/api/v1/auth/login', 'hold');
    const outcome = settle(c.login('a@example.test', 'pw'));
    const answer = await arrived('/api/v1/auth/login');
    nextUser = ['b'];
    await c.login('b@example.test', 'pw');
    answer((res) => send(res, 202, { mfa_required: true, challenge_token: 'late', available_methods: ['totp'] }));

    expect(await outcome).toBeInstanceOf(AuthError);
    await assertHolds(c, 'b');
  });

  it('an adoption overtaken by a later login changes nothing', async () => {
    const c = client();
    script('/oauth2/token', 'hold');
    const outcome = settle(adopt(c));
    const answer = await arrived('/oauth2/token');
    await c.login('b@example.test', 'pw');
    answer(ccToken);

    expect(await outcome).toBeInstanceOf(AuthError);
    expect((await nextCall(c)).authorization).toBeUndefined();
  });

  it('a later-started login that fails blocks nothing', async () => {
    const c = client();
    script('/api/v1/auth/login', 'hold', (res) => send(res, 401, {}));
    const first = c.login('a@example.test', 'pw');
    const answer = await arrived('/api/v1/auth/login');
    await settle(c.login('b@example.test', 'pw'));
    answer();
    await first;

    await assertHolds(c, 'a');
  });
});

// -- a late 401 ----------------------------------------------------------------------------------

describe.each(CALLS.slice(0, 2))('a 401 that arrives after the token was renewed: %s', (_name, path, call) => {
  it('is answered by one replay and no second refresh', async () => {
    const c = await signedIn();
    script(path, 'hold', (res) => send(res, 401, {}));
    const first = settle(call(c));
    const answer = await arrived(path);
    await call(c);
    answer((res) => send(res, 401, {}));

    expect(await first).toBe('resolved');
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(count(path)).toBe(4);
  });
});

// -- a sign-in without its cookie ----------------------------------------------------------------

it('a first login answered without its session cookie fails and signs nobody in', async () => {
  const c = client();
  script('/api/v1/auth/login', (res) => send(res, 200, loginBody('a')));

  await expect(c.login('a@example.test', 'pw')).rejects.toBeInstanceOf(AuthError);
  expect(c.session.authenticated).toBe(false);
  expect(await jarOf(c)).toEqual({});
});

it('a logout forgets the tenant of the signed-in account', async () => {
  const c = await signedIn();
  await c.logout();

  expect(c.session.resolvedPrincipalTenantId).toBeUndefined();
});

it('a code exchange answered without an id_token is refused', async () => {
  const provider = createOidcClient(client().session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
  script('/oauth2/token', (res) => send(res, 200, { access_token: 'a', refresh_token: 'r', token_type: 'Bearer', expires_in: 900, scope: 'openid' }));
  const outcome = await settle(
    provider.oidcExchange({
      code: 'c',
      codeVerifier: new Sensitive('v'),
      redirectUri: 'https://app.example.test/cb',
      nonce: 'n',
      tenantId: UUID,
      configuration: { issuer: 'https://issuer.example.test', token_endpoint: `${base}/oauth2/token` } as never,
    } as never),
  );

  expect(outcome).toBeInstanceOf(AuthError);
  expect((outcome as AuthError & { reason?: string }).reason).toBe('id_token_missing');
});

// -- the gRPC rows -------------------------------------------------------------------------------

const unauthenticated = () => Object.assign(new Error('expired'), { code: GrpcStatus.UNAUTHENTICATED });

/** A call that is refused `refusals` times and then answers. */
function refused(refusals: number) {
  let n = 0;
  return vi.fn(async () => {
    n += 1;
    if (n <= refusals) throw unauthenticated();
    return 'ok';
  });
}

describe('gRPC rows', () => {
  const session = (c: AxiamClient) => c.session as NodeSession;

  it('row 1: a late refresh answer after another login: the call is not repeated', async () => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const call = refused(1);
    const outcome = settle(callWithRefresh(session(c), call));
    const answer = await arrived('/api/v1/auth/refresh');
    await c.login('b@example.test', 'pw');
    answer();

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(call).toHaveBeenCalledTimes(1);
    await assertHolds(c, 'b');
  });

  it('row 4: a late UNAUTHENTICATED after another login: no refresh, no replay', async () => {
    const c = await signedIn();
    let reject: (err: unknown) => void = () => undefined;
    const call = vi.fn(() => new Promise<string>((_resolve, fail) => (reject = fail)));
    const outcome = settle(callWithRefresh(session(c), call));
    await c.login('b@example.test', 'pw');
    reject(unauthenticated());

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(call).toHaveBeenCalledTimes(1);
    expect(count('/api/v1/auth/refresh')).toBe(0);
  });

  it('row 5: a login between the refresh and the replay stops the replay', async () => {
    const c = await signedIn();
    const refresh = session(c).refreshShared.bind(session(c));
    vi.spyOn(session(c), 'refreshShared').mockImplementation(async () => {
      await refresh();
      await c.login('b@example.test', 'pw');
    });
    const call = refused(1);

    expect(await settle(callWithRefresh(session(c), call))).toBeInstanceOf(AuthError);
    expect(call).toHaveBeenCalledTimes(1);
  });

  it('row 16: a refused refresh is neither retried nor reused', async () => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', (res) => send(res, 401, {}), (res) => send(res, 401, {}));
    for (let i = 1; i <= 2; i += 1) {
      expect(await settle(callWithRefresh(session(c), refused(9)))).not.toBe('resolved');
      expect(count('/api/v1/auth/refresh')).toBe(i);
    }
  });

  it('a late UNAUTHENTICATED after the token was renewed: one replay, no second refresh', async () => {
    const c = await signedIn();
    let reject: (err: unknown) => void = () => undefined;
    let n = 0;
    const late = vi.fn(() => ((n += 1) === 1 ? new Promise<string>((_resolve, fail) => (reject = fail)) : Promise.resolve('ok')));
    const outcome = callWithRefresh(session(c), late);
    await callWithRefresh(session(c), refused(1));
    reject(unauthenticated());

    expect(await outcome).toBe('ok');
    expect(count('/api/v1/auth/refresh')).toBe(1);
    expect(late).toHaveBeenCalledTimes(2);
  });

  it('a call without an access token is not sent', async () => {
    const call = vi.fn(async () => 'sent');

    await expect(callWithRefresh(session(client()), call)).rejects.toBeInstanceOf(AuthError);
    expect(call).not.toHaveBeenCalled();
    expect(seen).toHaveLength(0);
  });
});

it('a logout after a second login does not wait on, or end, the first session’s refresh', async () => {
  const c = await signedIn();
  script('/api/v1/auth/refresh', 'hold');
  const first = settle(c.refresh());
  const answer = await arrived('/api/v1/auth/refresh');
  await c.login('b@example.test', 'pw');
  const out = settle(c.logout());
  await until(() => count('/api/v1/auth/logout') === 1);
  answer();
  await out;
  await first;

  const sent = seen.find((r) => r.path === '/api/v1/auth/logout')!;
  expect(sent.headers.cookie).toContain(token('b'));
});

// -- §9 required test 24: the session a logout names ----------------------------------------------

describe.each(SIGN_INS)('test 24: %s is the session that logout ends', (_name, run) => {
  it.each(['before', 'after'] as const)('the earlier refresh answered %s the logout', async (when) => {
    const c = await signedIn();
    script('/api/v1/auth/refresh', 'hold');
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    await run(c); // the scripted server signs `b` in
    const ending = settle(c.logout());
    if (when === 'before') answer();
    expect(await ending).toBe('resolved');
    if (when === 'after') answer();
    await refresh;

    const logouts = seen.filter((r) => r.path === '/api/v1/auth/logout');
    expect(logouts).toHaveLength(1);
    expect(logouts[0].headers.cookie).toContain(token('b'));
    expect(logouts[0].headers['x-csrf-token']).toBe('csrf-b-1');
    expect(await jarOf(c)).toEqual({});
  });
});

// -- §9 required test 25: an overtaken sign-in sends nothing more ----------------------------------

const OVERTAKE: [string, (c: AxiamClient) => Promise<unknown>][] = [
  ['logout', (c) => settle(c.logout())],
  ['close', async (c) => c.close()],
  ['a later login', (c) => c.login('c@example.test', 'pw')],
];

describe.each(OVERTAKE)('test 25: after %s', (_name, overtake) => {
  const START = '/api/v1/auth/opaque/login/start';
  const FINISH = '/api/v1/auth/opaque/login/finish';
  const started = { opaque_session: 's', ke2: 'aa', ksf: 'argon2id', memory_kib: 19456, iterations: 2, parallelism: 1 };

  it('loginOpaque sends no finish', async () => {
    installOpaque();
    const c = client();
    script(START, 'hold');
    const outcome = settle(c.loginOpaque('b@example.test', 'pw'));
    const answer = await arrived(START);
    await overtake(c);
    answer();

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count(FINISH)).toBe(0);
  });

  it('loginOpaque does not fall back to the password', async () => {
    installOpaque();
    const c = client();
    script(START, 'hold');
    const outcome = settle(c.loginOpaque('b@example.test', 'the-password'));
    const answer = await arrived(START);
    await overtake(c);
    // An envelope that does not open, under `optional`.
    answer((res) => send(res, 200, { ...started, ke2: FAILING_KE2, mode: 'optional' }));

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(seen.filter((r) => r.body.includes('the-password'))).toEqual([]);
  });

  it('an adopted client-credentials grant is not requested', async () => {
    const c = client();
    const DISCOVERY = '/.well-known/openid-configuration';
    script(DISCOVERY, 'hold');
    const provider = createOidcClient(c.session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
    const outcome = settle(provider.loginClientCredentials({ adoptAsCredential: true, tenantId: UUID }));
    const answer = await arrived(DISCOVERY);
    await overtake(c);
    answer((res) => send(res, 200, { issuer: base, token_endpoint: `${base}/oauth2/token` }));

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count('/oauth2/token')).toBe(0);
  });
});

describe.each(OVERTAKE)('a device login overtaken during discovery by %s', (_name, overtake) => {
  it('starts no grant', async () => {
    const c = await signedIn();
    const DISCOVERY = '/.well-known/openid-configuration';
    script(DISCOVERY, 'hold');
    const outcome = settle(oidc(c).deviceLogin({ tenantId: UUID, onUserCode: () => undefined }));
    const answer = await arrived(DISCOVERY);
    await overtake(c);
    answer((res) =>
      send(res, 200, { issuer: base, device_authorization_endpoint: `${base}/oauth2/device_authorization`, token_endpoint: `${base}/oauth2/token` }),
    );

    expect(await outcome).toBeInstanceOf(AuthError);
    expect(count('/oauth2/device_authorization')).toBe(0);
  });
});

describe('test 25: a browser sign-in that waits for a refresh', () => {
  it.each(['logout', 'close'] as const)('is not sent after a %s', async (end) => {
    const c = new AxiamClient({ baseUrl: base, tenantId: UUID, orgId: UUID });
    await c.login('a@example.test', 'pw');
    script('/api/v1/auth/refresh', 'hold');
    const refresh = settle(c.refresh());
    const answer = await arrived('/api/v1/auth/refresh');
    const login = settle(c.login('b@example.test', 'pw'));
    const ending = end === 'logout' ? settle(c.logout()) : Promise.resolve(c.close());
    answer();
    await Promise.all([refresh, ending]);

    expect(await login).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/login')).toBe(1);
    if (end === 'logout') expect(c.session.authenticated).toBe(false);
  });
});

// -- §18.1 rule 4: use after close -----------------------------------------------------------------

describe('a closed client', () => {
  const configuration = {
    issuer: 'https://issuer.example.test',
    token_endpoint: 'https://issuer.example.test/oauth2/token',
    introspection_endpoint: 'https://issuer.example.test/oauth2/introspect',
    revocation_endpoint: 'https://issuer.example.test/oauth2/revoke',
    device_authorization_endpoint: 'https://issuer.example.test/oauth2/device_authorization',
    pushed_authorization_request_endpoint: 'https://issuer.example.test/oauth2/par',
    end_session_endpoint: 'https://issuer.example.test/oauth2/logout',
  } as never;
  const sso = { federationConfigId: 'f', redirectUri: 'https://app.example.test/cb' };
  const token1 = new Sensitive('t');

  it.each<[string, (o: ReturnType<typeof oidc>) => Promise<unknown>]>([
    ['oidcDiscover', (o) => o.oidcDiscover()],
    ['loginClientCredentials', (o) => o.loginClientCredentials({ tenantId: UUID, configuration })],
    ['loginClientCredentials, adopted', (o) => o.loginClientCredentials({ adoptAsCredential: true, tenantId: UUID, configuration })],
    ['loginWithProviderIdToken', (o) => o.loginWithProviderIdToken('google', 'i', 'n', { tenantId: UUID, configuration } as never)],
    ['introspect', (o) => o.introspect({ token: token1, tenantId: UUID, configuration })],
    ['revoke', (o) => o.revoke({ token: token1, tenantId: UUID, configuration })],
    ['ssoStart', (o) => o.ssoStart(sso)],
    ['ssoStartOauth2', (o) => o.ssoStartOauth2(sso)],
    ['ssoProviders', (o) => o.ssoProviders()],
    ['ssoComplete', (o) => o.ssoComplete({ state: 's', code: 'c' })],
    ['ssoCompleteOauth2', (o) => o.ssoCompleteOauth2({ state: 's', code: 'c' })],
    ['ssoCompleteHandoff', (o) => o.ssoCompleteHandoff({ code: 'c' })],
    ['deviceAuthorize', (o) => o.deviceAuthorize({ tenantId: UUID, configuration })],
    ['tokenExchange', (o) => o.tokenExchange({ subjectToken: token1, subjectTokenType: 'x', tenantId: UUID, configuration } as never)],
    ['umaListResources', (o) => o.umaListResources(token1)],
    ['logoutUrl', (o) => o.logoutUrl({ idToken: token1, configuration })],
    ['verifyLogoutToken', (o) => o.verifyLogoutToken('a.b.c', configuration)],
  ])('refuses %s and sends nothing', async (_name, call) => {
    const c = client();
    const provider = createOidcClient(c.session as NodeSession, { clientId: 'app', clientSecret: 's' } as never);
    c.close();

    const outcome = await settle(call(provider));
    expect(outcome).toBeInstanceOf(NetworkError);
    expect((outcome as Error).message).toContain('client is closed');
    expect(seen).toEqual([]);
  });
});
