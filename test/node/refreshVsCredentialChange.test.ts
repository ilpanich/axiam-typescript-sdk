// CONTRACT.md §9 rule 8: a refresh still in flight when a login, logout or close happens does not
// bring the earlier session back. A real local server, so the cookie agent stores Set-Cookie the
// way it does in production; the refresh response is held by hand, with no sleeps.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import { createNodeClient } from '../../src/node/session.js';
import { AxiamClient } from '../../src/rest/client.js';

const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
const token = (who: string) =>
  `${part({ alg: 'EdDSA' })}.${part({ sub: who, tenant_id: 't-1', org_id: 'o-1' })}.sig`;

function sessionReply(res: ServerResponse, who: string): void {
  res.writeHead(200, {
    'content-type': 'application/json',
    'set-cookie': [
      `axiam_access=${token(who)}; Path=/; HttpOnly`,
      `axiam_refresh=refresh-${who}; Path=/api/v1/auth/refresh; HttpOnly`,
      `axiam_csrf=csrf-${who}; Path=/`,
    ],
  });
  res.end(JSON.stringify({ user: { id: who, username: who, email: 'a@example.test' }, session_id: who, expires_in: 900 }));
}

function gate(): { open: () => void; wait: Promise<void> } {
  let open!: () => void;
  const wait = new Promise<void>((resolve) => (open = resolve));
  return { open, wait };
}

let server: Server;
let base: string;
let logins: string[];
let refreshStatus: number;
let started: ReturnType<typeof gate>;
let release: ReturnType<typeof gate>;
let requests: { url: string; headers: IncomingMessage['headers'] }[];
/** What `/authz/check` answers, one status per request; 200 once empty. */
let checkStatuses: number[];
let beforeCheckAnswer: (() => Promise<void>) | undefined;

beforeEach(async () => {
  logins = ['first', 'second'];
  refreshStatus = 200;
  started = gate();
  release = gate();
  requests = [];
  checkStatuses = [];
  beforeCheckAnswer = undefined;
  server = createServer((req, res) => {
    void (async () => {
      requests.push({ url: req.url!, headers: req.headers });
      if (req.url === '/api/v1/auth/login') return sessionReply(res, logins.shift()!);
      if (req.url === '/api/v1/auth/refresh') {
        started.open();
        await release.wait;
        if (refreshStatus !== 200) {
          res.writeHead(refreshStatus, { 'set-cookie': 'axiam_access=; Path=/' });
          return res.end();
        }
        return sessionReply(res, 'stale');
      }
      if (req.url === '/api/v1/auth/logout') {
        res.writeHead(204);
        return res.end();
      }
      const hook = beforeCheckAnswer;
      beforeCheckAnswer = undefined;
      await hook?.();
      res.writeHead(checkStatuses.shift() ?? 200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ allowed: true }));
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  release.open();
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

const count = (path: string) => requests.filter((r) => r.url === path).length;

async function signedIn(): Promise<AxiamClient> {
  const client = createNodeClient({ baseUrl: base, tenantSlug: 'acme' });
  await client.login('a@example.test', 'pw');
  return client;
}

/**
 * Every cookie the client would send (the probe's path is inside the refresh cookie's scope),
 * plus the cached access token.
 */
async function held(client: AxiamClient): Promise<Record<string, string>> {
  await client.session.axios.get('/api/v1/auth/refresh/probe');
  const header = requests.pop()!.headers.cookie ?? '';
  const out: Record<string, string> = {};
  for (const pair of header.split('; ').filter(Boolean)) {
    const [name, value] = pair.split('=');
    out[name] = value;
  }
  const { tokenManager } = client.session as unknown as {
    tokenManager: { cachedAccessToken(): { expose(): string } | null };
  };
  const cached = tokenManager.cachedAccessToken();
  if (cached) out.cached = cached.expose();
  return out;
}

const SECOND = {
  axiam_access: token('second'),
  axiam_refresh: 'refresh-second',
  axiam_csrf: 'csrf-second',
  cached: token('second'),
};

async function settle(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => 'resolved',
    (err: unknown) => err,
  );
}

describe.each([200, 401])('a late refresh answering %i is discarded', (status) => {
  it.each(['login', 'logout', 'close'] as const)('after %s', async (change) => {
    refreshStatus = status;
    const client = await signedIn();
    const waiters = [settle(client.refresh()), settle(client.refresh())];
    await started.wait;

    // A logout waits for the refresh on the wire and uses its result (§9 rule 9); the client
    // holds nothing from the start.
    let ending: Promise<unknown> = Promise.resolve();
    if (change === 'login') await client.login('b@example.test', 'pw');
    else if (change === 'logout') ending = settle(client.logout());
    else client.close();
    release.open();
    await ending;

    for (const outcome of await Promise.all(waiters)) expect(outcome).toBeInstanceOf(AuthError);
    expect(count('/api/v1/auth/refresh')).toBe(1);
    if (change === 'login') {
      expect(await held(client)).toEqual(SECOND);
      await client.checkAccess({ action: 'read', resourceId: 'r' });
      const sent = requests.at(-1)!.headers;
      expect(sent.cookie).toContain(token('second'));
      expect(sent['x-csrf-token']).toBe('csrf-second');
    } else {
      expect(await held(client)).toEqual({});
    }
    if (change === 'logout') {
      await expect(client.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
      expect(count('/api/v1/authz/check')).toBe(0);
    }
  });
});

it('the 401 path and an explicit refresh share one refresh call', async () => {
  const client = await signedIn();
  checkStatuses = [401];
  const explicit = client.refresh();
  await started.wait;
  const check = client.checkAccess({ action: 'read', resourceId: 'r' });
  // The refusal has to be in before the refresh is answered.
  await new Promise<void>((resolve) => {
    const poll = () => (checkStatuses.length === 0 ? resolve() : setImmediate(poll));
    poll();
  });
  release.open();
  await Promise.all([explicit, check]);
  expect(count('/api/v1/auth/refresh')).toBe(1);
  expect((await held(client)).axiam_access).toBe(token('stale'));
});

it('a request of the earlier session is not replayed under the new one', async () => {
  const client = await signedIn();
  checkStatuses = [401];
  beforeCheckAnswer = async () => {
    await client.login('b@example.test', 'pw');
  };
  await expect(client.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
  expect(count('/api/v1/authz/check')).toBe(1);
  expect(count('/api/v1/auth/refresh')).toBe(0);
  expect(await held(client)).toEqual(SECOND);
});

it('without a jar of its own (browser) a login waits for the refresh, then wins', async () => {
  const client = new AxiamClient({ baseUrl: base, tenantId: 't-1', orgId: 'o-1' });
  await client.login('a@example.test', 'pw');
  const refreshed = settle(client.refresh());
  await started.wait;
  const login = client.login('b@example.test', 'pw');
  // The login is not sent while the refresh is on the wire: the browser would store the late
  // response's cookies over the new session's.
  for (let turn = 0; turn < 5; turn += 1) await new Promise((resolve) => setImmediate(resolve));
  expect(count('/api/v1/auth/login')).toBe(1);
  release.open();
  await login;
  expect(await refreshed).toBeInstanceOf(AuthError);
  expect(requests.map((r) => r.url)).toEqual(['/api/v1/auth/login', '/api/v1/auth/refresh', '/api/v1/auth/login']);
});

describe('a retried request belongs to the session it was sent under', () => {
  it('a §16 retry is not sent under the next session', async () => {
    const client = await signedIn();
    checkStatuses = [503];
    beforeCheckAnswer = async () => {
      await client.login('b@example.test', 'pw');
    };

    await expect(client.checkAccess({ action: 'read', resourceId: 'r' })).rejects.toBeInstanceOf(AuthError);
    expect(count('/api/v1/authz/check')).toBe(1);
  });
});
