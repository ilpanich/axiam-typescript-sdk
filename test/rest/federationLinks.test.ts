// CONTRACT.md §38 (contract 1.74) — linking a sign-in provider to an existing
// account: the §38.5 required tests for the browser link (row 1) and the
// native ID-token link (row 3).
//
// Every secret below is generated at run time (no credential literal in the
// repository), and the redaction assertions never print one.

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { ConflictError, NotFoundError, ValidationError } from '../../src/management/errors.js';
import { createNodeSession } from '../../src/node/session.js';
import { nativeNonce } from '../../src/node/oidcPkce.js';
import { AxiamClient } from '../../src/rest/client.js';
import { AuthError, AuthzError, NetworkError, Sensitive } from '../../src/rest/index.js';
import { assertNoFragment, exhaustiveErrorRenderings, freshSecret, renderings } from '../redaction.js';

const BASE_URL = 'https://axiam.test';
const TENANT_ID = '22222222-2222-4222-8222-222222222222';
const ORG_ID = '33333333-3333-4333-8333-333333333333';
const CONFIG_ID = '44444444-4444-4444-8444-444444444444';
const LINK_ID = '55555555-5555-4555-8555-555555555555';
const LINKS = '/api/v1/users/me/federation-links';

interface Seen {
  method: string;
  path: string;
  contentType: string | null;
  text: string;
  json: unknown;
}

const server = setupServer();
let seen: Seen[] = [];
let refreshes = 0;

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  seen = [];
  refreshes = 0;
});
afterAll(() => server.close());

function client(): AxiamClient {
  const c = new AxiamClient({ baseUrl: BASE_URL, tenantId: TENANT_ID, orgId: ORG_ID });
  c.session.authenticated = true;
  return c;
}

/**
 * Answer `method path` with `status`/`body`, recording each request. A refresh
 * is counted and refused, so a §9 guard that tries one gives up without
 * replaying: every link request is then seen exactly once.
 */
function mount(method: 'get' | 'post' | 'delete', path: string, status: number, body?: unknown, headers?: Record<string, string>): void {
  server.use(
    http[method](`${BASE_URL}${path}`, async ({ request }) => {
      const text = await request.text();
      let json: unknown;
      try {
        json = text ? JSON.parse(text) : undefined;
      } catch {
        json = undefined;
      }
      seen.push({ method: request.method, path: new URL(request.url).pathname, contentType: request.headers.get('content-type'), text, json });
      return body === undefined
        ? new HttpResponse(null, { status, headers })
        : HttpResponse.json(body as Record<string, unknown>, { status, headers });
    }),
    http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
      refreshes += 1;
      return HttpResponse.json({ message: 'refresh refused' }, { status: 401 });
    }),
  );
}

const linkWire = (over: Record<string, unknown> = {}) => ({
  id: LINK_ID,
  federation_config_id: CONFIG_ID,
  provider_name: 'Corp Google',
  provider_kind: 'google',
  external_account: 'alice@example.com',
  external_email: 'alice@example.com',
  created_at: '2026-12-21T10:00:00Z',
  ...over,
});

describe('§38.5 test 1 — link_request_shapes', () => {
  it('start sends exactly the table keys, verbatim redirect_uri, and omits invitation_token when not given', async () => {
    const password = freshSecret();
    const invitation = freshSecret();
    const redirect = 'https://console.example.com/auth/callback?x=1#frag';
    mount('post', `${LINKS}/start`, 200, { authorize_url: 'https://idp.example/authorize?state=s1', state: 's1', expires_in_secs: 600 });

    const started = await client().startProviderLink(CONFIG_ID, redirect, new Sensitive(password));
    expect(started).toEqual({ authorizeUrl: 'https://idp.example/authorize?state=s1', state: 's1', expiresInSecs: 600 });
    await client().startProviderLink(CONFIG_ID, redirect, password, new Sensitive(invitation));

    expect(seen.map((s) => [s.method, s.path])).toEqual([
      ['POST', `${LINKS}/start`],
      ['POST', `${LINKS}/start`],
    ]);
    expect(seen[0].json).toEqual({ federation_config_id: CONFIG_ID, redirect_uri: redirect, current_password: password });
    expect(Object.keys(seen[0].json as object)).not.toContain('invitation_token');
    expect(seen[1].json).toEqual({
      federation_config_id: CONFIG_ID,
      redirect_uri: redirect,
      current_password: password,
      invitation_token: invitation,
    });
  });

  it('complete, unlink, native and list use their method, path and body keys', async () => {
    const password = freshSecret();
    const code = freshSecret();
    const idToken = freshSecret();
    const nonce = freshSecret();
    mount('post', `${LINKS}/complete`, 200, { link: linkWire(), already_linked: false });
    mount('delete', `${LINKS}/${LINK_ID}`, 204);
    mount('post', `${LINKS}/native`, 200, { link: linkWire(), already_linked: false });
    mount('get', LINKS, 200, { links: [], providers: [] });

    const c = client();
    await c.completeProviderLink('s1', new Sensitive(code));
    await c.unlinkProvider(LINK_ID, new Sensitive(password));
    await c.linkProviderIdToken('corp-google', new Sensitive(idToken), new Sensitive(nonce), new Sensitive(password));
    await c.listMyProviderLinks();

    expect(seen.map((s) => [s.method, s.path])).toEqual([
      ['POST', `${LINKS}/complete`],
      ['DELETE', `${LINKS}/${LINK_ID}`],
      ['POST', `${LINKS}/native`],
      ['GET', LINKS],
    ]);
    expect(seen[0].json).toEqual({ state: 's1', code });
    // The DELETE carries its body, as JSON.
    expect(seen[1].json).toEqual({ current_password: password });
    expect(seen[1].contentType).toMatch(/^application\/json/);
    expect(seen[2].json).toEqual({ provider: 'corp-google', id_token: idToken, nonce, current_password: password });
    expect(seen[3].text).toBe('');
  });

  it('native link sends the RAW nonce of a nativeNonce() pair, never the hash', async () => {
    mount('post', `${LINKS}/native`, 200, { link: linkWire(), already_linked: false });
    const pair = nativeNonce();
    await client().linkProviderIdToken(CONFIG_ID, freshSecret(), pair, freshSecret());
    const body = seen[0].json as Record<string, string>;
    expect(body.nonce).toBe(pair.raw.expose());
    expect(body.nonce).not.toBe(pair.hashed);
  });
});

describe('§38.5 test 2 — link_start_and_complete_share_cookie_jar', () => {
  // A real loopback server: a Node jar's Cookie header is added inside the
  // cookie agent, a layer msw never reaches.
  // The binding value is not the credential under test (it is an opaque
  // per-attempt marker), so a random UUID is enough to tell two jars apart.
  // `__Host-` needs Secure on a real browser; the plain-http mock uses the
  // jar-acceptable name to keep the binding semantics.
  const BINDING = `axiam_fed_bind=${randomUUID()}`;
  let real: Server;
  let realBase = '';
  const completionCookies: Array<string | undefined> = [];

  beforeAll(async () => {
    server.close();
    real = createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        const path = new URL(req.url ?? '/', 'http://x').pathname;
        if (req.method === 'POST' && path === `${LINKS}/start`) {
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `${BINDING}; Path=/; HttpOnly; SameSite=Lax`,
          });
          res.end(JSON.stringify({ authorize_url: 'https://idp.example/a', state: 's1', expires_in_secs: 600 }));
          return;
        }
        if (req.method === 'POST' && path === `${LINKS}/complete`) {
          completionCookies.push(req.headers.cookie);
          const bound = (req.headers.cookie ?? '').split(/;\s*/).includes(BINDING);
          res.writeHead(bound ? 200 : 401, { 'content-type': 'application/json' });
          res.end(JSON.stringify(bound ? { link: linkWire(), already_linked: false } : { message: 'unauthorized' }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });
    await new Promise<void>((resolve) => real.listen(0, '127.0.0.1', resolve));
    realBase = `http://127.0.0.1:${(real.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => real.close(() => resolve()));
    server.listen({ onUnhandledFrame: 'error' });
  });

  function nodeClient(): AxiamClient {
    const c = new AxiamClient(
      { baseUrl: realBase, tenantId: TENANT_ID, orgId: ORG_ID },
      createNodeSession({ baseUrl: realBase, tenantId: TENANT_ID, orgId: ORG_ID }),
    );
    c.session.authenticated = true;
    return c;
  }

  it('the start response cookie rides on the completion of the same client, and not on another', async () => {
    const c = nodeClient();
    await c.startProviderLink(CONFIG_ID, 'https://console.example.com/cb', freshSecret());
    const result = await c.completeProviderLink('s1', freshSecret());
    expect(result.link.externalAccount).toBe('alice@example.com');

    const other = nodeClient();
    await expect(other.completeProviderLink('s1', freshSecret())).rejects.toBeInstanceOf(AuthError);

    expect(completionCookies).toHaveLength(2);
    expect((completionCookies[0] ?? '').split(/;\s*/)).toContain(BINDING);
    expect(completionCookies[1] ?? '').not.toContain('axiam_fed_bind=');
  });
});

describe('§38.5 test 3 — link_result_decoded', () => {
  it('already_linked false and true are both successes exposing link.externalAccount', async () => {
    for (const already of [false, true]) {
      mount('post', `${LINKS}/complete`, 200, { link: linkWire({ external_email: null, external_account: '…a1b2' }), already_linked: already });
      const result = await client().completeProviderLink('s1', freshSecret());
      expect(result.alreadyLinked).toBe(already);
      expect(result.link.externalAccount).toBe('…a1b2');
      expect(result.link.externalEmail).toBeUndefined();
      expect(result.link).toMatchObject({ id: LINK_ID, federationConfigId: CONFIG_ID, providerKind: 'google' });
      server.resetHandlers();
    }
  });

  it('list decodes both arrays, an unknown protocol and provider_kind included', async () => {
    mount('get', LINKS, 200, {
      links: [linkWire(), linkWire({ id: 'x', provider_kind: 'quantum_idp', external_email: undefined })],
      providers: [
        { id: CONFIG_ID, provider_name: 'Apple', provider_kind: 'apple', protocol: 'OidcConnect', linkable_in_browser: false, linkable_with_native_token: true },
        { id: 'y', provider_name: 'Future', provider_kind: 'future_kind', protocol: 'Carrier-Pigeon', linkable_in_browser: true, linkable_with_native_token: false },
      ],
    });
    const mine = await client().listMyProviderLinks();
    expect(mine.links).toHaveLength(2);
    expect(mine.links[0]).toEqual({
      id: LINK_ID,
      federationConfigId: CONFIG_ID,
      providerName: 'Corp Google',
      providerKind: 'google',
      externalAccount: 'alice@example.com',
      externalEmail: 'alice@example.com',
      createdAt: '2026-12-21T10:00:00Z',
    });
    expect(mine.links[1].providerKind).toBe('quantum_idp');
    expect(mine.providers[0]).toEqual({
      id: CONFIG_ID,
      providerName: 'Apple',
      providerKind: 'apple',
      protocol: 'OidcConnect',
      linkableInBrowser: false,
      linkableWithNativeToken: true,
    });
    expect(mine.providers[1].protocol).toBe('Carrier-Pigeon');
    expect(mine.providers[1].providerKind).toBe('future_kind');
  });
});

/** Every operation, with fresh fixture secrets, as one table. */
function operations(secrets: { password: string; invitation: string; code: string; idToken: string; nonce: string }) {
  return [
    { name: 'start', method: 'post' as const, path: `${LINKS}/start`, stepUp: true,
      call: (c: AxiamClient) => c.startProviderLink(CONFIG_ID, 'https://console.example.com/cb', new Sensitive(secrets.password), new Sensitive(secrets.invitation)) },
    { name: 'complete', method: 'post' as const, path: `${LINKS}/complete`, stepUp: false,
      call: (c: AxiamClient) => c.completeProviderLink('s1', new Sensitive(secrets.code)) },
    { name: 'unlink', method: 'delete' as const, path: `${LINKS}/${LINK_ID}`, stepUp: true,
      call: (c: AxiamClient) => c.unlinkProvider(LINK_ID, new Sensitive(secrets.password)) },
    { name: 'native', method: 'post' as const, path: `${LINKS}/native`, stepUp: true,
      call: (c: AxiamClient) => c.linkProviderIdToken('corp-google', new Sensitive(secrets.idToken), { raw: new Sensitive(secrets.nonce) }, new Sensitive(secrets.password)) },
    { name: 'list', method: 'get' as const, path: LINKS, stepUp: false,
      call: (c: AxiamClient) => c.listMyProviderLinks() },
  ];
}

function freshSecrets() {
  return {
    password: freshSecret(),
    invitation: freshSecret(),
    code: freshSecret(),
    idToken: freshSecret(),
    nonce: freshSecret(),
  };
}

const ERROR_ROWS: Array<{ status: number; type: new (...args: never[]) => Error; also?: new (...args: never[]) => Error; body: Record<string, unknown> }> = [
  { status: 400, type: NetworkError, also: ValidationError, body: { message: 'invalid request' } },
  { status: 401, type: AuthError, body: { message: 'unauthorized' } },
  { status: 403, type: AuthzError, body: { message: 'forbidden' } },
  { status: 404, type: AuthzError, also: NotFoundError, body: { message: 'not found' } },
  { status: 409, type: AuthzError, also: ConflictError, body: { message: 'conflict' } },
  { status: 429, type: NetworkError, body: { message: 'too many' } },
];

describe('§38.5 test 4 — link_errors_mapped_once', () => {
  for (const row of ERROR_ROWS) {
    it(`${row.status} maps per §38.2 after exactly one request, for every operation`, async () => {
      for (const op of operations(freshSecrets())) {
        mount(op.method, op.path, row.status, row.body, row.status === 429 ? { 'Retry-After': '0' } : undefined);
        const err = await op.call(client()).then(
          () => undefined,
          (e: unknown) => e,
        );
        expect(err, `${op.name} ${row.status}`).toBeInstanceOf(row.type);
        if (row.also) expect(err, `${op.name} ${row.status}`).toBeInstanceOf(row.also);
        // No §16 retry on any status.
        expect(seen.filter((s) => s.path === op.path), `${op.name} ${row.status}`).toHaveLength(1);
        // Only the list enters the §9 guard (refused here): the others carry a
        // password or the single-use link state, or are sent once (rule 12).
        if (row.status === 401) expect(refreshes, op.name).toBe(op.method === 'get' ? 1 : 0);
        else expect(refreshes, op.name).toBe(0);
        server.resetHandlers();
        seen = [];
        refreshes = 0;
      }
    });
  }

  it('a 401 on complete is the answer: the link state is single-use, so no refresh and no replay', async () => {
    let calls = 0;
    server.use(
      http.post(`${BASE_URL}${LINKS}/complete`, () => {
        calls += 1;
        return calls === 1
          ? HttpResponse.json({ message: 'expired' }, { status: 401 })
          : HttpResponse.json({ link: linkWire(), already_linked: false });
      }),
      http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
        refreshes += 1;
        return HttpResponse.json({});
      }),
    );
    await expect(client().completeProviderLink('s1', freshSecret())).rejects.toBeInstanceOf(AuthError);
    expect(refreshes).toBe(0);
    expect(calls).toBe(1);
  });

  it('a transport failure is a NetworkError, sent once', async () => {
    let calls = 0;
    server.use(
      http.post(`${BASE_URL}${LINKS}/native`, () => {
        calls += 1;
        return HttpResponse.error();
      }),
    );
    await expect(client().linkProviderIdToken('p', freshSecret(), freshSecret(), freshSecret())).rejects.toBeInstanceOf(NetworkError);
    expect(calls).toBe(1);
  });
});

describe('§38.5 test 5 — link_secrets_not_logged', () => {
  it('no fixture secret reaches a log, an error, or a rendering of a result', async () => {
    const secrets = freshSecrets();
    const logged: string[] = [];
    const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
        logged.push(args.map((a) => String(a)).join(' '));
      }),
    );
    const telemetry: unknown[] = [];
    const out: string[] = [];
    try {
      const outcomes: Array<{ status: number; body: Record<string, unknown> | undefined }> = [
        ...ERROR_ROWS.map((r) => ({ status: r.status, body: r.body })),
        { status: 500, body: { message: 'boom' } },
      ];
      for (const op of operations(secrets)) {
        // Success first.
        const ok = op.name === 'start'
          ? { authorize_url: 'https://idp.example/a', state: 's1', expires_in_secs: 600 }
          : op.name === 'unlink'
            ? undefined
            : op.name === 'list'
              ? { links: [linkWire()], providers: [] }
              : { link: linkWire(), already_linked: false };
        mount(op.method, op.path, op.name === 'unlink' ? 204 : 200, ok);
        const c = new AxiamClient({ baseUrl: BASE_URL, tenantId: TENANT_ID, orgId: ORG_ID, retryEnabled: false, telemetryHook: (e) => telemetry.push(e) });
        c.session.authenticated = true;
        out.push(renderings(await op.call(c)));
        server.resetHandlers();
        for (const outcome of outcomes) {
          mount(op.method, op.path, outcome.status, outcome.body);
          const err = await op.call(c).then(() => undefined, (e: unknown) => e);
          expect(err).toBeInstanceOf(Error);
          out.push(exhaustiveErrorRenderings(err));
          server.resetHandlers();
        }
      }
    } finally {
      spies.forEach((s) => s.mockRestore());
    }
    const haystack = [...out, ...logged, renderings(telemetry)].join('\n');
    for (const [label, secret] of Object.entries(secrets)) assertNoFragment(haystack, secret, label);
  });
});

describe('§38 rule 9 — console sign-in only', () => {
  it('a 403 is surfaced as is: no other credential, no second request', async () => {
    mount('post', `${LINKS}/native`, 403, { message: 'a console sign-in is required' });
    const err = await client().linkProviderIdToken('p', freshSecret(), freshSecret(), freshSecret()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AuthzError);
    expect(seen).toHaveLength(1);
  });
});
