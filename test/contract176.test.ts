// CONTRACT.md contract 1.76: the client-side clauses AXIAM 1.9.0 brought.

import { inspect } from 'node:util';
import express from 'express';
import Fastify from 'fastify';
import { http, HttpResponse } from 'msw';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Sensitive } from '../src/core/sensitive.js';
import { NetworkError } from '../src/core/errors.js';
import { axiamMiddleware, requireAccess } from '../src/middleware/express.js';
import { axiamPlugin } from '../src/middleware/fastify.js';
import { authenticateRequest, type VerifiableSession } from '../src/middleware/verifyCore.js';
import { completeOidcLogin } from '../src/middleware/oidcLoginCore.js';
import { setDirectoryConfigFrom } from '../src/management/checks.js';
import type { DirectoryConfig } from '../src/management/models.js';
import { createVerifier, JWKS_PATH } from '../src/node/jwks.js';
import {
  BASE_URL,
  EXAMPLE_ID,
  managementClient,
  mockServer,
  mountJson,
  ORG_ID,
  TENANT_ID,
} from './managementSupport.js';

const server = mockServer();
const directoryPath = `/api/v1/tenants/${TENANT_ID}/directory`;
const lockReportPath = `/api/v1/account-lock-reports/${EXAMPLE_ID}`;

/** A token-shaped value whose `sub` is `subject`; nothing verifies it. */
function heldToken(subject: string): string {
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'EdDSA' })}.${part({ sub: subject })}.${part({ at: Date.now() })}`;
}

const directory: DirectoryConfig = {
  base_dn: 'dc=example,dc=test',
  bind_dn: 'cn=sync,dc=example,dc=test',
  bind_secret_set: true,
  created_at: '2026-12-30T00:00:00Z',
  enabled: true,
  group_mappings: [],
  group_member_attribute: 'memberOf',
  group_nesting_depth: 3,
  jit_provisioning: false,
  kind: 'ldap',
  start_tls: false,
  sync_interval_secs: 3600,
  tenant_id: TENANT_ID,
  trust_anchors_pem: [],
  updated_at: '2026-12-30T00:00:00Z',
  url: 'ldaps://ldap.example.test',
  user_attribute_map: {},
  user_filter: '(uid={username})',
} as unknown as DirectoryConfig;

describe('§30.2 link_deletion_grace_days', () => {
  it('update sends 0, set without it sends none, and a response without it decodes', async () => {
    const client = managementClient();
    const patched = mountJson(server, 'PATCH', directoryPath, 200, directory);
    const put = mountJson(server, 'PUT', directoryPath, 200, directory);

    const answered = await client.directory.update({ link_deletion_grace_days: 0 });
    expect(answered.link_deletion_grace_days).toBeUndefined();
    expect(patched[0]!.json).toEqual({ link_deletion_grace_days: 0 });

    await client.directory.set(setDirectoryConfigFrom(directory));
    expect(put[0]!.json).not.toHaveProperty('link_deletion_grace_days');
  });

  it('a read-modify-write carries it, 0 included', () => {
    expect(setDirectoryConfigFrom({ ...directory, link_deletion_grace_days: 0 }).link_deletion_grace_days).toBe(0);
  });
});

describe('§27.18 (c) account-lock report address history', () => {
  const report = {
    change_id: EXAMPLE_ID,
    current_email: 'now@example.test',
    new_email: 'new@example.test',
    old_email: 'old@example.test',
  };

  it('reads as empty from a server that does not send it', async () => {
    mountJson(server, 'GET', lockReportPath, 200, report);
    const answered = await managementClient().users.getLockReport(EXAMPLE_ID);
    expect(answered.address_history).toEqual([]);
  });

  it('keeps every address out of the debug rendering, and readable', async () => {
    const history = [{ changed_at: 'then', old_email: 'first@example.test', new_email: 'second@example.test' }];
    mountJson(server, 'GET', '/api/v1/account-lock-reports', 200, {
      items: [{ ...report, address_history: history }],
      total: 1,
      offset: 0,
      limit: 200,
    });
    const [answered] = await managementClient().users.listLockReportsAll();
    for (const shown of [inspect(answered, { depth: 9 }), inspect(answered!.address_history, { depth: 9 })]) {
      expect(shown).not.toContain('@example.test');
    }
    expect(answered!.old_email).toBe(report.old_email);
    expect(answered!.address_history).toEqual(history);
  });
});

describe('§27.18 a string path parameter is one path segment', () => {
  const root = `/api/v1/organizations/${ORG_ID}/email-templates`;

  it('percent-encodes it', async () => {
    const paths: string[] = [];
    server.use(
      http.get(`${BASE_URL}/*`, ({ request }) => {
        paths.push(new URL(request.url).pathname);
        return HttpResponse.json({});
      }),
    );
    await managementClient().emailTemplates.getOrg('a/../b?c#d');
    expect(paths).toEqual([`${root}/a%2F..%2Fb%3Fc%23d`]);
  });

  it.each(['', '.', '..'])('refuses %j before sending anything', async (value) => {
    const seen = vi.fn();
    server.use(
      http.all(`${BASE_URL}/*`, () => {
        seen();
        return HttpResponse.json({});
      }),
    );
    const client = managementClient();
    await expect(client.emailTemplates.getOrg(value)).rejects.toBeInstanceOf(NetworkError);
    await expect(client.emailTemplates.inOrg(value || '..').listOrg()).rejects.toBeInstanceOf(NetworkError);
    await expect(client.privacy.getOidcConsentClient(value)).resolves.toBeDefined();
    expect(seen).toHaveBeenCalledTimes(1); // the consent client id is a query parameter
  });
});

describe('§27.18 (b) rotating a service account ends its tokens', () => {
  const rotate = `/api/v1/service-accounts/${EXAMPLE_ID}/rotate-secret`;

  function holding(subject: string) {
    const client = managementClient();
    client.session.clientAccessToken = new Sensitive(heldToken(subject));
    return client;
  }

  it('drops the adopted token of the rotated account', async () => {
    mountJson(server, 'POST', rotate, 200, { client_secret: heldToken('x') });
    const client = holding(EXAMPLE_ID.toUpperCase());
    await client.serviceAccounts.rotateSecret(EXAMPLE_ID);
    expect(client.session.bearerToken).toBeUndefined();
    expect(client.session.authenticated).toBe(false);
  });

  it('keeps the token of anyone else', async () => {
    mountJson(server, 'POST', rotate, 200, { client_secret: heldToken('x') });
    const client = holding(ORG_ID);
    await client.serviceAccounts.rotateSecret(EXAMPLE_ID);
    expect(client.session.bearerToken).toBeDefined();
    expect(client.session.authenticated).toBe(true);
  });

  it('keeps it when the rotation is refused', async () => {
    mountJson(server, 'POST', rotate, 403, { error: 'authorization_denied' });
    const client = holding(EXAMPLE_ID);
    await expect(client.serviceAccounts.rotateSecret(EXAMPLE_ID)).rejects.toThrow();
    expect(client.session.bearerToken).toBeDefined();
  });
});

describe('§12.4 rule 2 and §10: guards', () => {
  const tokens: string[] = [];
  let keys: object[] = [];
  let fetches = 0;

  beforeAll(async () => {
    const made = [];
    for (const kid of ['first', 'second']) {
      const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
      made.push({ ...(await exportJWK(publicKey)), kid, alg: 'EdDSA' });
      tokens.push(
        await new SignJWT({ sub: 'user-1', tenant_id: TENANT_ID, aud: 'axiam:user' })
          .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'at+jwt' })
          .setExpirationTime('10m')
          .sign(privateKey),
      );
    }
    keys = made;
  });

  afterEach(() => {
    fetches = 0;
    vi.restoreAllMocks();
  });

  function jwks(status = 200): void {
    server.use(
      http.get(`${BASE_URL}${JWKS_PATH}`, () => {
        fetches += 1;
        return HttpResponse.json({ keys }, { status });
      }),
    );
  }

  const session = (debug: (...args: unknown[]) => void = vi.fn()): VerifiableSession => ({
    jwksVerifier: createVerifier(BASE_URL),
    tenantHeaderValue: TENANT_ID,
    expectedAudience: 'axiam:user',
    logger: { debug },
  });

  it('accepts either key of a two-key set, fetching it once', async () => {
    jwks();
    const guard = session();
    for (const token of [...tokens, ...tokens]) {
      await expect(authenticateRequest(guard, token)).resolves.toMatchObject({ userId: 'user-1' });
    }
    expect(fetches).toBe(1);
  });

  /** Status and body from the Express guard and the Fastify one, each changed by `later` once built. */
  async function answers(
    token: string,
    debug: (...args: unknown[]) => void,
    later: (built: VerifiableSession) => void = () => undefined,
  ): Promise<unknown[]> {
    const one = session(debug);
    const two = session(debug);
    const app = express().use(axiamMiddleware(one));
    const listening = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => listening.once('listening', resolve));
    const fastify = Fastify();
    await fastify.register(axiamPlugin(two));
    fastify.get('/', async () => 'no');
    later(one);
    later(two);
    try {
      const headers = { authorization: `Bearer ${token}` };
      const { port } = listening.address() as { port: number };
      const first = await fetch(`http://127.0.0.1:${port}/`, { headers });
      const second = await fastify.inject({ url: '/', headers });
      return [
        [first.status, await first.json()],
        [second.statusCode, second.json()],
      ];
    } finally {
      listening.close();
      await fastify.close();
    }
  }

  async function refusedBoth(token: string, debug: (...args: unknown[]) => void): Promise<unknown[]> {
    const both = (await answers(token, debug)) as [number, unknown][];
    expect(both.map(([status]) => status)).toEqual([401, 401]);
    return both.map(([, body]) => body);
  }

  const GENERIC = { error: 'authentication_failed', message: 'invalid or expired token' };

  it('answers a refused token with one text and records the reason', async () => {
    jwks();
    server.use(http.all('http://127.0.0.1:*/*', () => undefined));
    const debug = vi.fn<(...args: unknown[]) => void>();
    const [, payload] = tokens[0]!.split('.');
    const forged = `${tokens[0]!.split('.')[0]}.${payload}.${tokens[1]!.split('.')[2]}`;
    expect(await refusedBoth(forged, debug)).toEqual([GENERIC, GENERIC]);
    expect(debug).toHaveBeenCalledWith('axiam_sdk.guard', 'token refused', { reason: expect.any(String) });
    expect(JSON.stringify(debug.mock.calls)).not.toContain(payload);
  });

  it('answers 500 with a fixed text when it finds itself misconfigured at a request', async () => {
    jwks();
    server.use(http.all('http://127.0.0.1:*/*', () => undefined));
    const debug = vi.fn<(...args: unknown[]) => void>();
    const internal = { error: 'internal_error', message: 'the server is misconfigured' };
    expect(await answers(tokens[0]!, debug, (built) => delete built.expectedAudience)).toEqual([
      [500, internal],
      [500, internal],
    ]);
    expect(debug).toHaveBeenCalledWith('axiam_sdk.guard', 'guard misconfigured', {
      reason: expect.stringContaining('expectedAudience'),
    });
  });

  it('keeps the transport error of an authorization check out of the 503', async () => {
    jwks();
    server.use(http.all('http://127.0.0.1:*/*', () => undefined));
    const debug = vi.fn<(...args: unknown[]) => void>();
    const failing = {
      checkAccess: () => Promise.reject(new NetworkError('connect ECONNREFUSED 10.0.0.7:8443')),
    };
    const app = express()
      .use(axiamMiddleware(session()))
      .get('/', requireAccess({ ...session(), authzClient: failing }, 'read', EXAMPLE_ID, { logger: { debug } }));
    const listening = app.listen(0, '127.0.0.1');
    await new Promise((resolve) => listening.once('listening', resolve));
    try {
      const { port } = listening.address() as { port: number };
      const res = await fetch(`http://127.0.0.1:${port}/`, { headers: { authorization: `Bearer ${tokens[0]}` } });
      expect(res.status).toBe(503);
      expect(await res.json()).toEqual({ error: 'authz_unavailable', message: 'authorization service unavailable' });
      expect(JSON.stringify(debug.mock.calls)).toContain('10.0.0.7');
    } finally {
      listening.close();
    }
  });

  it('says no more when the keys cannot be fetched, and records that', async () => {
    jwks(500);
    server.use(http.all('http://127.0.0.1:*/*', () => undefined));
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const debug = vi.fn<(...args: unknown[]) => void>();
    expect(await refusedBoth(tokens[0]!, debug)).toEqual([GENERIC, GENERIC]);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('JSON Web Key Set could not be fetched'));
    expect(JSON.stringify(warn.mock.calls)).not.toContain(tokens[0]);
    expect(debug).toHaveBeenCalled();
  });
});

describe('§12.8 rule 6: what a failed callback says', () => {
  // eslint-disable-next-line no-control-regex
  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

  it('repeats neither an unknown error nor its description, and logs both escaped', async () => {
    const text = `call ${Date.now()}\r\nforged line`;
    const logged: string[] = [];
    const outcome = await completeOidcLogin(
      {
        redirectUri: 'https://app.example.test/cb',
        logger: { debug: (_e: string, _m: string, context?: object) => logged.push(...Object.values(context ?? {}).map(String)) },
      } as unknown as Parameters<typeof completeOidcLogin>[0],
      { error: 'x\nforged', error_description: text },
    );

    expect(outcome).toMatchObject({ kind: 'error', status: 401, body: { error: 'authentication_failed' } });
    const body = JSON.stringify((outcome as { body: object }).body);
    expect(body).toContain('the sign-in failed');
    expect(body).not.toContain('forged');
    expect(logged).toHaveLength(2);
    for (const value of logged) expect(value).not.toMatch(CONTROL);
    expect(logged.join(' ')).toContain('forged line');
  });

  it('logs a server refusal of a guard without its control characters', async () => {
    const debug = vi.fn();
    const handler = requireAccess(
      {
        authzClient: { checkAccess: () => Promise.resolve({ allowed: false, reason: 'no\r\nforged' }) },
      } as unknown as Parameters<typeof requireAccess>[0],
      'read',
      'd0c00000-0000-4000-8000-000000000001',
      { logger: { debug } },
    );
    const res = { status: () => res, json: vi.fn(), setHeader: () => undefined };

    await handler({ axiamUser: { userId: 'u', roles: [], scopes: [] }, params: {}, headers: {} } as never, res as never, vi.fn());

    expect(res.json).toHaveBeenCalledWith({ error: 'authorization_denied', message: 'access denied' });
    const context = debug.mock.calls.at(-1)?.[2] as { reason: string };
    expect(context.reason).not.toMatch(CONTROL);
    expect(context.reason).toContain('forged');
  });
});
