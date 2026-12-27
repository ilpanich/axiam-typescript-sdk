// CONTRACT.md §12.8 rule 5 (contract 1.75): the tenant of the code exchange, on the login and the
// callback route of both adapters.

import { createHash } from 'node:crypto';
import express from 'express';
import Fastify from 'fastify';
import { createServer as createHttpServer, type RequestListener } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { http, HttpResponse } from 'msw';
import { oidcLoginHandlers } from '../../src/middleware/express.js';
import { oidcLoginPlugin } from '../../src/middleware/fastify.js';
import type { OidcLoginOptions } from '../../src/middleware/oidcLoginCore.js';
import { createOidcClient } from '../../src/node/oidc.js';
import { MemoryOidcStateStore } from '../../src/node/oidcState.js';
import { createNodeClient, type NodeSession } from '../../src/node/session.js';
import { Sensitive } from '../../src/core/index.js';
import {
  BASE_URL,
  CLIENT_ID,
  createMockState,
  createServer,
  discoveryHandler,
  generateSigningKey,
  jwksHandler,
  REDIRECT_URI,
  signIdToken,
  tokenHandler,
  tokenResponse,
  type OidcMockState,
} from '../node/oidcTestKit.js';

const server = createServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'bypass' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const OPTION = '77777777-7777-4777-8777-777777777777';
const RESOLVED = '88888888-8888-4888-8888-888888888888';

interface App {
  get(path: string, cookie?: string): Promise<Response>;
  close(): Promise<void>;
}

const listen = async (handler: RequestListener): Promise<App> => {
  const app = createHttpServer(handler);
  await new Promise<void>((resolve) => app.listen(0, '127.0.0.1', resolve));
  const { port } = app.address() as AddressInfo;
  return {
    get: (path, cookie) =>
      fetch(`http://127.0.0.1:${port}${path}`, { redirect: 'manual', headers: cookie ? { cookie } : {} }),
    close: () => new Promise((resolve) => app.close(() => resolve())),
  };
};

const ADAPTERS: [string, (options: OidcLoginOptions) => Promise<App>][] = [
  [
    'Express',
    (options) => {
      const { login, callback } = oidcLoginHandlers(options);
      const app = express();
      app.get('/auth/login', login);
      app.get('/auth/callback', callback);
      return listen(app);
    },
  ],
  [
    'Fastify',
    async (options) => {
      const app = Fastify();
      await app.register(oidcLoginPlugin(options));
      await app.ready();
      return listen((req, res) => app.routing(req, res));
    },
  ],
];

/** A client that knows its tenant by slug only, and the store its login route uses. */
function slugClient() {
  const client = createNodeClient({ baseUrl: BASE_URL, tenantSlug: 'acme', orgSlug: 'acme-org' });
  const oidc = createOidcClient(client.session as NodeSession, { clientId: CLIENT_ID });
  const store = new MemoryOidcStateStore();
  let nonce = '';
  const save = store.save.bind(store);
  store.save = async (entry) => {
    nonce = entry.nonce;
    await save(entry);
  };
  return { client, oidc, store, nonce: () => nonce };
}

async function idp(nonce: () => string): Promise<OidcMockState> {
  const key = await generateSigningKey('tenant-kid');
  const state = createMockState();
  server.use(
    discoveryHandler(state),
    jwksHandler(state, [key.jwk]),
    tokenHandler(state, async () =>
      HttpResponse.json(tokenResponse({ id_token: await signIdToken(key, { nonce: nonce() }) })),
    ),
  );
  return state;
}

/** A sign-in through both routes; the callback's answer. */
async function signIn(app: App): Promise<Response> {
  const login = await app.get('/auth/login');
  expect(login.status).toBe(302);
  const state = new URL(login.headers.get('location')!).searchParams.get('state')!;
  return app.get(`/auth/callback?state=${state}&code=c`, login.headers.get('set-cookie')!.split(';')[0]);
}

describe.each(ADAPTERS)('§12.8 rule 5, the tenant of the exchange — %s', (_name, build) => {
  it.each([undefined, 'acme'])('a slug client with tenantId %j is refused before the redirect', async (tenantId) => {
    const { oidc, store, nonce } = slugClient();
    const state = await idp(nonce);
    const app = await build({ client: oidc, store, redirectUri: REDIRECT_URI, ...(tenantId ? { tenantId } : {}) });

    const login = await app.get('/auth/login');

    expect(login.status).toBe(500);
    expect(login.headers.get('location')).toBeNull();
    expect(login.headers.get('set-cookie')).toBeNull();
    const body = (await login.json()) as { error: string; message: string };
    expect(body.error).toBe('configuration_error');
    expect(body.message).toContain('tenantId');
    expect(state.discoveryCalls).toBe(0);
    await app.close();
  });

  it('a callback with no tenant sends no token request', async () => {
    const { oidc, store, nonce } = slugClient();
    const state = await idp(nonce);
    const app = await build({ client: oidc, store, redirectUri: REDIRECT_URI });
    await store.save({
      state: 'st',
      nonce: 'n',
      codeVerifier: new Sensitive('v'),
      redirectUri: REDIRECT_URI,
      bindingDigest: createHash('sha256').update('bound', 'ascii').digest('hex'),
    });

    const callback = await app.get('/auth/callback?state=st&code=c', '__Host-axiam_oidc_bind=bound');

    expect(callback.status).toBe(500);
    expect(((await callback.json()) as { error: string }).error).toBe('configuration_error');
    expect(callback.headers.get('set-cookie')).toContain('Max-Age=0');
    expect(state.tokenCalls).toBe(0);
    await app.close();
  });

  it('with the option set, the token request carries it', async () => {
    const { oidc, store, nonce } = slugClient();
    const state = await idp(nonce);
    const app = await build({ client: oidc, store, redirectUri: REDIRECT_URI, tenantId: OPTION });

    expect((await signIn(app)).status).toBe(200);
    expect(state.tokenTenantIds).toEqual([OPTION]);
    await app.close();
  });

  it('after a login on the same client, the token request carries the tenant it resolved', async () => {
    const { client, oidc, store, nonce } = slugClient();
    const state = await idp(nonce);
    const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const access = `${part({ alg: 'EdDSA' })}.${part({ sub: 'a', tenant_id: RESOLVED, org_id: OPTION })}.s`;
    server.use(
      http.post(`${BASE_URL}/api/v1/auth/login`, () =>
        HttpResponse.json(
          { user: { id: 'a', username: 'a', email: 'a@example.test', tenant_id: RESOLVED }, session_id: 's', expires_in: 900 },
          { headers: [['set-cookie', `axiam_access=${access}; Path=/`]] },
        ),
      ),
    );
    await client.login('a@example.test', 'pw');
    const app = await build({ client: oidc, store, redirectUri: REDIRECT_URI });

    expect((await signIn(app)).status).toBe(200);
    expect(state.tokenTenantIds).toEqual([RESOLVED]);
    await app.close();
  });
});
