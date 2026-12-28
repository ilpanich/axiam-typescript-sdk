// The server gives `axiam_access` a Max-Age equal to the token's lifetime, so the cookie jar drops
// it while `axiam_refresh` lives on. Refresh must still work then. A real local server, so the
// cookie agent stores the cookies as in production; only the clock is faked.

import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import { createNodeClient } from '../../src/node/session.js';
import type { AxiamClient } from '../../src/rest/client.js';

const LIFETIME = 900;
const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
const ACCESS = `${part({ alg: 'EdDSA' })}.${part({ sub: 'u', tenant_id: 't-1', org_id: 'o-1' })}.sig`;

let server: Server;
let base: string;
let refreshBodies: string[];
let checkCookies: string[];

beforeEach(async () => {
  refreshBodies = [];
  checkCookies = [];
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const cookie = req.headers.cookie ?? '';
      if (req.url === '/api/v1/auth/login' || req.url === '/api/v1/auth/mfa/verify') {
        return session();
      }
      if (req.url === '/api/v1/auth/refresh') {
        refreshBodies.push(body);
        if (cookie.includes('axiam_refresh=')) return session();
        res.writeHead(401);
        return res.end();
      }
      if (req.url === '/api/v1/auth/logout') {
        res.writeHead(204);
        return res.end();
      }
      checkCookies.push(cookie);
      res.writeHead(cookie.includes('axiam_access=') ? 200 : 401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ allowed: true }));
    });
    function session(): void {
      res.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': [
          `axiam_access=${ACCESS}; Path=/; HttpOnly; Max-Age=${LIFETIME}`,
          'axiam_refresh=r; Path=/api/v1/auth/refresh; HttpOnly; Max-Age=2592000',
          'axiam_csrf=c; Path=/; Max-Age=2592000',
        ],
      });
      res.end(
        JSON.stringify({ user: { id: 'u', username: 'u', email: 'a@example.test' }, session_id: 's', expires_in: LIFETIME }),
      );
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  vi.useRealTimers();
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

async function expiredClient(signIn: 'login' | 'verifyMfa' = 'login'): Promise<AxiamClient> {
  const client = createNodeClient({ baseUrl: base, tenantSlug: 'acme' });
  if (signIn === 'login') await client.login('a@example.test', 'pw');
  else await client.verifyMfa('mfa', '123456');
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(Date.now() + (LIFETIME + 1) * 1000);
  return client;
}

describe('refresh after the access cookie expired', () => {
  it.each(['login', 'verifyMfa'] as const)('works automatically after %s', async (kind) => {
    const client = await expiredClient(kind);

    await expect(client.can('read', 'r')).resolves.toBe(true);
    expect(checkCookies[0]).not.toContain('axiam_access=');
    expect(refreshBodies.map((b) => JSON.parse(b))).toEqual([{ tenant_id: 't-1', org_id: 'o-1' }]);
  });

  it('works when asked for', async () => {
    const client = await expiredClient();

    await client.refresh();
    expect(refreshBodies.map((b) => JSON.parse(b))).toEqual([{ tenant_id: 't-1', org_id: 'o-1' }]);
  });

  it('forgets the tenant and organization at logout, and sends no refresh afterwards', async () => {
    const client = await expiredClient();
    await client.logout();

    expect(client.session.buildRefreshBody()).toEqual({});
    await expect(client.refresh()).rejects.toBeInstanceOf(AuthError);
    // The one refresh is the logout's own: the access cookie had expired, so it was renewed
    // privately to end the session at the server (§9 rule 9).
    expect(refreshBodies).toHaveLength(1);
  });

  it('forgets the tenant and organization at close', async () => {
    const client = await expiredClient();
    client.close();

    expect(client.session.buildRefreshBody()).toEqual({});
  });
});
