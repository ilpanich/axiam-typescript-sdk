// CONTRACT §27.4 rule 3: a tenant id taken from the session goes out only under that session's
// credentials. (The organization id of this SDK comes from the configuration only.)

import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import axios, { type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import { __resetOpaqueModuleForTests, __setOpaqueModuleForTests } from '../../src/core/opaque.js';
import { createNodeClient } from '../../src/node/session.js';
import { AxiamClient } from '../../src/rest/client.js';
import { opaqueEnrollmentForSelf } from '../../src/rest/opaque.js';

const TENANT: Record<string, string> = {
  a: '11111111-1111-4111-8111-111111111111',
  b: '22222222-2222-4222-8222-222222222222',
};
const NAMED = '77777777-7777-4777-8777-777777777777';
const PAGE = { items: [], total: 0, offset: 0, limit: 50 };

const part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
const token = (who: string, n: number) =>
  `${part({ alg: 'EdDSA' })}.${part({ sub: who, tenant_id: TENANT[who], who, n })}.sig`;
const user = (who: string) => ({
  user: { id: who, username: who, email: `${who}@x`, tenant_id: TENANT[who] },
  session_id: who,
  expires_in: 900,
});

interface Sent {
  path: string;
  body: string;
  /** Whose access cookie the request carried. */
  as: string;
}

let server: Server;
let base: string;
let sent: Sent[];

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => (body += chunk.toString()));
    req.on('end', () => {
      const path = new URL(req.url!, 'http://x').pathname;
      const cookie = req.headers.cookie ?? '';
      const session = (who: string, n: number, answer: object) => {
        res.writeHead(200, {
          'content-type': 'application/json',
          'set-cookie': [
            `axiam_access=${token(who, n)}; Path=/`,
            `axiam_refresh=r-${who}; Path=/api/v1/auth/refresh`,
          ],
        });
        res.end(JSON.stringify(answer));
      };
      if (path === '/api/v1/auth/login') {
        const who = (JSON.parse(body) as { username_or_email: string }).username_or_email;
        return session(who, 1, user(who));
      }
      if (path === '/api/v1/auth/refresh') {
        return session(/axiam_refresh=r-(\w)/.exec(cookie)![1]!, 2, { expires_in: 900 });
      }
      if (path === '/api/v1/auth/logout') return res.writeHead(204).end();
      const claims = /axiam_access=[^.]*\.([^.]*)/.exec(cookie)?.[1];
      const as = claims ? (JSON.parse(Buffer.from(claims, 'base64url').toString()) as { who: string }).who : '';
      sent.push({ path, body, as });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(PAGE));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
beforeEach(() => {
  sent = [];
});
afterEach(() => __resetOpaqueModuleForTests());
afterAll(() => {
  server.closeAllConnections();
  server.close();
});

const concerns = (config: InternalAxiosRequestConfig) =>
  /\/tenants\/|register\/start|\/users|\/resources/.test(config.url ?? '');

/** Runs `change` after the id was read and before the request records its session. */
function beforeTheRequest(client: AxiamClient, change: () => Promise<unknown>): void {
  let done = false;
  client.session.axios.interceptors.request.use(async (config) => {
    if (!done && concerns(config)) {
      done = true;
      await change();
    }
    return config;
  });
}

/** Runs `change` after the last interceptor, before the transport takes the jar's cookies. */
function beforeTheTransport(client: AxiamClient, change: () => Promise<unknown>): void {
  const { defaults } = client.session.axios;
  const original = defaults.adapter;
  let done = false;
  defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
    if (!done && concerns(config)) {
      done = true;
      await change();
    }
    return axios.getAdapter(original)(config);
  }) as AxiosAdapter;
}

const calls: Record<string, (c: AxiamClient) => Promise<unknown>> = {
  read: (c) => c.ssf.listStreams(),
  'all pages': (c) => c.ssf.listStreamsAll(),
  write: (c) => c.ssf.deleteStream(NAMED),
};
const changes: Record<string, (c: AxiamClient) => Promise<unknown>> = {
  'sign-in': (c) => c.login('b', 'pw'),
  logout: (c) => c.logout(),
  'logout, sign-in': async (c) => {
    await c.logout();
    await c.login('b', 'pw');
  },
};

async function signedIn(options: object = {}): Promise<AxiamClient> {
  const client = createNodeClient({ baseUrl: base, tenantSlug: 'acme', orgSlug: 'acme', ...options });
  await client.login('a', 'pw');
  return client;
}

describe('§27.4 rule 3 under Node', () => {
  for (const [what, call] of Object.entries(calls)) {
    for (const [how, change] of Object.entries(changes)) {
      it(`${what}: a ${how} before the request is bound refuses it`, async () => {
        const client = await signedIn();
        beforeTheRequest(client, () => change(client));
        await expect(call(client)).rejects.toThrow(AuthError);
        expect(sent).toEqual([]);
      });

      it(`${what}: a ${how} before the transport never lends it other credentials`, async () => {
        const client = await signedIn();
        beforeTheTransport(client, () => change(client));
        await call(client).catch(() => undefined);
        expect(sent.map((r) => r.as)).toEqual(['a']);
      });
    }
  }

  it('still sends an id of the handle and a configured one', async () => {
    const onHandle = await signedIn();
    beforeTheRequest(onHandle, () => onHandle.login('b', 'pw'));
    await onHandle.ssf.forTenant(NAMED).listStreams();
    const configured = await signedIn({ tenantSlug: undefined, tenantId: NAMED });
    beforeTheRequest(configured, () => configured.login('b', 'pw'));
    await configured.ssf.listStreams();
    expect(sent.map((r) => r.path)).toEqual(Array(2).fill(`/api/v1/tenants/${NAMED}/ssf/streams`));
  });

  it('holds every page of a walk to its session, whatever names the ids', async () => {
    for (const walk of [
      (c: AxiamClient) => c.users.listAll(),
      (c: AxiamClient) => c.ssf.forTenant(NAMED).listStreamsAll(),
    ]) {
      const refused = await signedIn();
      beforeTheRequest(refused, () => refused.login('b', 'pw'));
      await expect(walk(refused)).rejects.toThrow(AuthError);
      expect(sent).toEqual([]);

      const lent = await signedIn();
      beforeTheTransport(lent, () => lent.login('b', 'pw'));
      await walk(lent).catch(() => undefined);
      expect(sent.splice(0).map((r) => r.as)).toEqual(['a']);
    }
  });

  it('holds every request of a manifest run to its session', async () => {
    const client = await signedIn();
    beforeTheRequest(client, () => client.login('b', 'pw'));
    await expect(client.manifest.plan({ resources: [{ key: 'r', name: 'r', resourceType: 't' }] } as never))
      .rejects.toThrow(AuthError);
    expect(sent).toEqual([]);
  });

  it('a refresh in between is no change of session', async () => {
    for (const seam of [beforeTheRequest, beforeTheTransport]) {
      const client = await signedIn();
      seam(client, () => client.refresh());
      await client.ssf.listStreams();
    }
    expect(sent.map((r) => r.as)).toEqual(['a', 'a']);
  });

  it('holds the own OPAQUE enrolment to the session its tenant came from', async () => {
    const client = await signedIn();
    __setOpaqueModuleForTests({
      opaqueAvailable: () => true,
      OpaqueRegistration: class {
        request = 'aa';
      },
    } as never);
    beforeTheRequest(client, () => client.login('b', 'pw'));
    await expect(opaqueEnrollmentForSelf(client, 'pw')).rejects.toThrow(/session changed/);
    expect(sent).toEqual([]);
  });
});

describe('§27.4 rule 3 in a browser', () => {
  /** Answers like the server; `hold` delays the sign-in's answer. */
  async function browser(hold?: Promise<void>): Promise<AxiamClient> {
    const client = new AxiamClient({ baseUrl: base, tenantSlug: 'acme', orgSlug: 'acme' });
    client.session.axios.defaults.adapter = (async (config: InternalAxiosRequestConfig) => {
      const answer = (data: unknown) => ({ status: 200, statusText: 'OK', headers: {}, config, data });
      if (config.url === '/api/v1/auth/login') {
        const who = (JSON.parse(config.data as string) as { username_or_email: string }).username_or_email;
        if (who === 'b') await hold;
        return answer(user(who));
      }
      sent.push({ path: config.url!, body: '', as: '' });
      return answer(PAGE);
    }) as AxiosAdapter;
    await client.login('a', 'pw');
    return client;
  }

  it('refuses the call after another sign-in', async () => {
    const client = await browser();
    beforeTheRequest(client, () => client.login('b', 'pw'));
    await expect(client.ssf.listStreams()).rejects.toThrow(AuthError);
    expect(sent).toEqual([]);
  });

  it('refuses the call while another sign-in may already have replaced the cookies', async () => {
    let release = (): void => undefined;
    const client = await browser(new Promise<void>((resolve) => (release = resolve)));
    const signingIn = client.login('b', 'pw');
    await expect(client.ssf.listStreams()).rejects.toThrow(AuthError);
    release();
    await signingIn;
    expect(sent).toEqual([]);
    await client.ssf.listStreams();
    expect(sent.map((r) => r.path)).toEqual([`/api/v1/tenants/${TENANT.b}/ssf/streams`]);
  });

  it('a sign-in replaces the identifiers in the step that makes it the session', async () => {
    const client = await browser();
    let atAdoption: string | undefined;
    client.session.axios.interceptors.response.use((response) => {
      atAdoption = client.session.resolvedTenantId;
      return response;
    });
    await client.login('b', 'pw');
    expect(atAdoption).toBe(TENANT.b);
  });
});
