// The re-check of the session fixes: a password or single-use proof is sent once, no redirect is
// followed for a write, logout with a token that names no session, and revoke for a public client.
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AuthError, Sensitive } from '../../src/core/index.js';
import { createOidcClient } from '../../src/node/oidc.js';
import { createNodeClient, type NodeSession } from '../../src/node/session.js';
import type { AxiamClient } from '../../src/rest/client.js';

const UUID = '11111111-1111-4111-8111-111111111111';
interface Seen {
  path: string;
  headers: IncomingMessage['headers'];
  body: string;
}

let server: Server;
let elsewhere: Server;
let base: string;
let away: string;
let seen: Seen[];
let followed: number;
let script: Map<string, { status: number; headers?: Record<string, string> }[]>;
let maxAge: number | undefined;

const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
const token = () =>
  `${part({ alg: 'EdDSA' })}.${part({ sub: 'a', tenant_id: UUID, org_id: UUID, jti: UUID })}.sig`;

function cookies(): string[] {
  const age = maxAge === undefined ? '' : `; Max-Age=${maxAge}`;
  return [
    `axiam_access=${token()}; Path=/; HttpOnly${age}`,
    'axiam_refresh=r; Path=/api/v1/auth/refresh; HttpOnly',
    'axiam_csrf=csrf; Path=/',
  ];
}

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => (body += chunk.toString()));
    req.on('end', () => {
      const path = new URL(req.url!, 'http://x').pathname;
      seen.push({ path, headers: req.headers, body });
      const next = script.get(path)?.shift();
      if (next) {
        res.writeHead(next.status, { 'content-type': 'application/json', ...next.headers });
        res.end('{}');
        return;
      }
      const signIn = path === '/api/v1/auth/login' || path === '/api/v1/auth/refresh';
      res.writeHead(200, { 'content-type': 'application/json', ...(signIn ? { 'set-cookie': cookies() } : {}) });
      res.end(
        JSON.stringify({
          user: { id: 'a', username: 'a', email: 'a@example.test' },
          session_id: 's',
          expires_in: 900,
          access_token: 'cc-token',
          token_type: 'Bearer',
          mfa_enabled: true,
          items: [],
        }),
      );
    });
  });
  elsewhere = createServer((_req, res) => {
    followed += 1;
    res.writeHead(200, { 'set-cookie': cookies() });
    res.end('{}');
  });
  for (const s of [server, elsewhere]) await new Promise<void>((resolve) => s.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  away = `http://127.0.0.1:${(elsewhere.address() as AddressInfo).port}/elsewhere`;
});

beforeEach(() => {
  seen = [];
  script = new Map();
  followed = 0;
  maxAge = undefined;
});
afterEach(() => server.closeAllConnections());
afterAll(() => {
  server.close();
  elsewhere.close();
});

const count = (path: string) => seen.filter((r) => r.path === path).length;

async function signedIn(): Promise<AxiamClient> {
  const c = createNodeClient({ baseUrl: base, tenantSlug: 'acme', orgSlug: 'acme-org' });
  await c.login('a@example.test', 'pw');
  return c;
}

const oidc = (c: AxiamClient, clientSecret?: string) =>
  createOidcClient(c.session as NodeSession, { clientId: 'app', ...(clientSecret ? { clientSecret } : {}) } as never);

const configuration = () =>
  ({ issuer: 'https://issuer.example.test', token_endpoint: `${base}/oauth2/token`, revocation_endpoint: `${base}/oauth2/revoke`, introspection_endpoint: `${base}/oauth2/introspect` }) as never;

const ONCE: [string, string, (c: AxiamClient) => Promise<unknown>][] = [
  ['mfaConfirm', '/api/v1/auth/mfa/confirm', (c) => c.mfaConfirm('000000')],
  ['mfaConfirm with a password', '/api/v1/auth/mfa/confirm', (c) => c.mfaConfirm('000000', 'wrong')],
  ['webauthnRegisterFinish', '/api/v1/auth/webauthn/register/finish', (c) => c.webauthnRegisterFinish('s', 'key', '{}')],
  ['completeProviderLink', '/api/v1/users/me/federation-links/complete', (c) => c.completeProviderLink('state', 'code')],
  ['confirmPasswordReset', '/api/v1/auth/reset/confirm', (c) => c.confirmPasswordReset({ token: 't', newPassword: 'p', tenantId: UUID })],
  ['mfaSetupConfirm', '/api/v1/auth/mfa/setup/confirm', (c) => c.mfaSetupConfirm('s', '000000')],
  ['users.resetMfa', `/api/v1/users/${UUID}/reset-mfa`, (c) => c.users.resetMfa(UUID, new Sensitive('wrong'))],
];

describe.each(ONCE)('%s answered 401', (_name, path, call) => {
  it('is sent once and starts no refresh', async () => {
    const c = await signedIn();
    script.set(path, [{ status: 401 }, { status: 401 }]);

    await expect(call(c)).rejects.toBeInstanceOf(Error);
    expect(count(path)).toBe(1);
    expect(count('/api/v1/auth/refresh')).toBe(0);
  });
});

it('a proof with an access token known to be expired is sent after a refresh', async () => {
  maxAge = 1;
  const c = await signedIn();
  maxAge = undefined;
  await new Promise((resolve) => setTimeout(resolve, 1100));
  await c.mfaConfirm('000000');

  expect(count('/api/v1/auth/mfa/confirm')).toBe(1);
  expect(count('/api/v1/auth/refresh')).toBe(1);
});

describe.each([301, 302, 303, 307, 308])('a %i answer', (status) => {
  const redirect = () => ({ status, headers: { location: away } });

  it('is not followed for a sign-in, a write, a refresh or a logout', async () => {
    const c = createNodeClient({ baseUrl: base, tenantSlug: 'acme', orgSlug: 'acme-org' });
    script.set('/api/v1/auth/login', [redirect()]);
    await expect(c.login('a@example.test', 'pw')).rejects.toBeInstanceOf(Error);
    await c.login('a@example.test', 'pw');
    script.set('/api/v1/auth/mfa/enroll', [redirect()]);
    await expect(c.mfaEnroll()).rejects.toBeInstanceOf(Error);
    script.set('/api/v1/auth/refresh', [redirect()]);
    await expect(c.refresh()).rejects.toBeInstanceOf(Error);
    await c.login('a@example.test', 'pw');
    script.set('/api/v1/auth/logout', [redirect()]);
    await expect(c.logout()).rejects.toBeInstanceOf(Error);

    expect(followed).toBe(0);
  });
});

describe('logout with an adopted token that names no session', () => {
  const adopt = (c: AxiamClient) =>
    oidc(c, 's').loginClientCredentials({ adoptAsCredential: true, tenantId: UUID, configuration: configuration() });
  const device = (c: AxiamClient) =>
    c.session.changeCredentials(async (signIn) => c.session.adoptBearer(signIn, new Sensitive('device-token')));

  it.each([
    ['client credentials', adopt],
    ['the device certificate', device],
  ])('%s: discards it, sends nothing and succeeds', async (_name, run) => {
    const c = await signedIn();
    await run(c);
    const before = seen.length;

    await c.logout();

    expect(seen.length).toBe(before);
    expect(c.session.bearerToken).toBeUndefined();
    await expect(c.users.list()).rejects.toBeInstanceOf(AuthError);
    expect(seen.length).toBe(before);
  });
});
it('a public client revokes with its client_id alone, and cannot introspect', async () => {
  const c = await signedIn();
  const provider = oidc(c);
  await provider.revoke({ token: 't', tenantId: UUID, configuration: configuration() });

  const sent = new URLSearchParams(seen.find((r) => r.path === '/oauth2/revoke')!.body);
  expect([...sent.keys()].sort()).toEqual(['client_id', 'token']);
  await expect(provider.introspect({ token: 't', tenantId: UUID, configuration: configuration() })).rejects.toBeInstanceOf(AuthError);
  expect(count('/oauth2/introspect')).toBe(0);
});
