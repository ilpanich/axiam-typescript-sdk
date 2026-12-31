// CONTRACT.md §12.1 rule 3 "Reads" (contract 1.76), §8b (a broker URL names a host), and two
// guard defects: an application error is not a refused token, and a logged id is one line.

import { randomBytes } from 'node:crypto';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { assertAmqpsUrl } from '../src/amqp/transport.js';
import { NetworkError } from '../src/core/errors.js';
import { mayFollow, refuseForeignRedirect } from '../src/core/redirectPolicy.js';
import { Sensitive } from '../src/core/sensitive.js';
import { createOidcClient } from '../src/node/oidc.js';
import { RevocationFeed } from '../src/node/revocationFeed.js';
import type { NodeSession } from '../src/node/session.js';
import { AxiamClient } from '../src/rest/client.js';
import { ORG_ID, TENANT_ID } from './managementSupport.js';

const running: Server[] = [];
afterEach(() => {
  for (const server of running.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

async function listen(handle: Parameters<typeof createServer>[1], host = '127.0.0.1'): Promise<number> {
  const server = createServer(handle);
  running.push(server);
  await new Promise<void>((done) => server.listen(0, host, done));
  return (server.address() as AddressInfo).port;
}

/** A target that records what reaches it, and a base that redirects every request there. */
async function redirecting(host: string): Promise<{ base: string; seen: IncomingHttpHeaders[] }> {
  const seen: IncomingHttpHeaders[] = [];
  const target = await listen((req, res) => {
    seen.push(req.headers);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"items":[],"total":0,"keys":[],"entries":[]}');
  }, host);
  const base = await listen((_req, res) => {
    res.writeHead(302, { location: `http://${host}:${target}/elsewhere` });
    res.end();
  });
  return { base: `http://127.0.0.1:${base}`, seen };
}

const clientFor = (baseUrl: string): AxiamClient =>
  new AxiamClient({ baseUrl, tenantId: TENANT_ID, orgId: ORG_ID, allowInsecure: true } as ConstructorParameters<
    typeof AxiamClient
  >[0]);

describe.each([
  ['another port', '127.0.0.1'],
  ['another host', 'localhost'],
])('a read redirected to %s', (_what, host) => {
  it('from a management read is a NetworkError, and the target sees nothing', async () => {
    const { base, seen } = await redirecting(host);
    const client = clientFor(base);
    client.session.authenticated = true;
    const error = await client.users.list().then(() => undefined, (e: unknown) => e);
    expect(error).toBeInstanceOf(NetworkError);
    expect(inspect(error, { depth: 20, showHidden: true })).not.toContain('/elsewhere');
    expect(seen).toHaveLength(0);
  });

  it('from discovery is a NetworkError, and the target sees nothing', async () => {
    const { base, seen } = await redirecting(host);
    const oidc = createOidcClient(clientFor(base).session as NodeSession, { clientId: 'app' });
    await expect(oidc.oidcDiscover()).rejects.toBeInstanceOf(NetworkError);
    expect(seen).toHaveLength(0);
  });

  it('from the revocation feed is not followed', async () => {
    const { base, seen } = await redirecting(host);
    await new RevocationFeed(base).refresh();
    expect(seen).toHaveLength(0);
  });
});

describe('discovery', () => {
  it('carries no bearer', async () => {
    const seen: IncomingHttpHeaders[] = [];
    const port = await listen((req, res) => {
      seen.push(req.headers);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    const session = clientFor(`http://127.0.0.1:${port}`).session as NodeSession;
    session.clientAccessToken = new Sensitive(randomBytes(16).toString('hex'));
    await createOidcClient(session, { clientId: 'app' }).oidcDiscover();
    expect(seen[0]!.authorization).toBeUndefined();
  });
});

describe('§8b: a broker URL without a readable host', () => {
  it.each(['amqps:///v', 'amqps://u:PW@/v', 'amqps://:5671/v', 'amqps://u:PW@host:99x/v', 'amqps://u:PW@'])(
    'refuses %s without naming any part of it',
    (shape) => {
      const password = randomBytes(8).toString('hex');
      const url = shape.replace('PW', password);
      let caught: unknown;
      try {
        assertAmqpsUrl(url);
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(NetworkError);
      expect(inspect(caught, { depth: 9 })).not.toContain(password);
    },
  );

  it('keeps a URL with a host and no user', () => {
    expect(() => assertAmqpsUrl('amqps://broker.test:5671/v')).not.toThrow();
  });
});

describe('§12.1 rule 3: which redirect of a read may be followed', () => {
  it.each([
    ['http://h/a', 'http://h/b', true],
    ['https://h/a', 'https://h:443/b', true],
    ['http://h/a', 'https://h/b', true],
    ['http://h:80/a', 'https://h:443/b', true],
    ['https://h/a', 'http://h/b', false],
    ['http://h:8080/a', 'https://h/b', false],
    ['http://h/a', 'https://h:8443/b', false],
    ['http://h/a', 'https://other/b', false],
    ['http://h/a', 'http://h:81/b', false],
  ])('%s -> %s: %s', (from, to, allowed) => {
    expect(mayFollow(new URL(from), new URL(to))).toBe(allowed);
  });

  it('keeps the bearer on the upgrade, and names no Location when it refuses', () => {
    const bearer = `Bearer ${randomBytes(16).toString('hex')}`;
    const request = { url: 'http://h/a', headers: { Authorization: bearer } };
    const options = { href: 'https://h/b', headers: {} as Record<string, unknown> };
    refuseForeignRedirect(options, undefined, request);
    expect(options.headers.Authorization === bearer).toBe(true);
    expect(() => refuseForeignRedirect({ href: 'http://elsewhere/x', headers: {} }, undefined, request)).toThrow(
      /^(?!.*elsewhere)/,
    );
  });
});

describe('a redirect within the origin', () => {
  async function moved(): Promise<{ base: string; seen: { url: string; headers: IncomingHttpHeaders }[] }> {
    const seen: { url: string; headers: IncomingHttpHeaders }[] = [];
    const port = await listen((req, res) => {
      seen.push({ url: req.url!, headers: req.headers });
      if (!req.url!.startsWith('/moved')) {
        res.writeHead(302, { location: `/moved${req.url}` });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"items":[],"total":0,"alg":"SHA-256","revoked":[]}');
    });
    return { base: `http://127.0.0.1:${port}`, seen };
  }

  it('is followed by a management read, with its tenant header and bearer', async () => {
    const { base, seen } = await moved();
    const client = clientFor(base);
    client.session.authenticated = true;
    client.session.clientAccessToken = new Sensitive(randomBytes(16).toString('hex'));
    await client.users.list();
    expect(seen).toHaveLength(2);
    expect(seen[1]!.headers['x-tenant-id']).toBe(TENANT_ID);
    expect(seen[1]!.headers.authorization !== undefined).toBe(true);
  });

  it('sends download_export once per hop', async () => {
    const { base, seen } = await moved();
    const client = clientFor(base);
    client.session.authenticated = true;
    await client.privacy.downloadExport(randomBytes(16).toString('hex'));
    expect(seen).toHaveLength(2);
  });

  it('is followed by the revocation feed', async () => {
    const { base, seen } = await moved();
    await new RevocationFeed(base).refresh();
    expect(seen).toHaveLength(2);
  });
});
