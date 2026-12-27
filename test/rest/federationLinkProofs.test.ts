// CONTRACT.md §38 rules 14-18 (contract 1.75): step-up at a linked provider,
// native attempts that start at the server, and link offers at sign-in.
//
// Every secret is generated at run time and no assertion prints one.

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { ConflictError, NotFoundError, ValidationError } from '../../src/management/errors.js';
import { OidcClient } from '../../src/node/oidc.js';
import { createNodeSession } from '../../src/node/session.js';
import { AxiamClient } from '../../src/rest/client.js';
import { AuthError, AuthzError, LinkProof, NetworkError, Sensitive } from '../../src/rest/index.js';
import { assertNoFragment, exhaustiveErrorRenderings, freshId, freshSecret, renderings } from '../redaction.js';

const BASE_URL = 'https://axiam.test';
const TENANT_ID = freshId();
const ORG_ID = freshId();
const CONFIG_ID = freshId();
const LINK_ID = freshId();
const LINKS = '/api/v1/users/me/federation-links';
const OFFER = '/api/v1/auth/federation/link-offer';
const CALLBACK = 'https://console.example.com/cb?x=1#frag';

interface Seen {
  method: string;
  path: string;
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

function mount(method: 'get' | 'post' | 'delete', path: string, status: number, body?: Record<string, unknown>): void {
  server.use(
    http[method](`${BASE_URL}${path}`, async ({ request }) => {
      const text = await request.text();
      seen.push({ method: request.method, path: new URL(request.url).pathname, json: text ? JSON.parse(text) : undefined });
      return body === undefined ? new HttpResponse(null, { status }) : HttpResponse.json(body, { status });
    }),
    http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
      refreshes += 1;
      return HttpResponse.json({});
    }),
  );
}

const linkWire = {
  id: LINK_ID,
  federation_config_id: CONFIG_ID,
  provider_name: 'GitHub',
  provider_kind: 'github',
  external_account: 'ada@example.com',
  can_step_up: false,
  created_at: '2026-12-21T10:00:00Z',
};
const linked = { link: linkWire, already_linked: false };
const started = { authorize_url: 'https://idp.example/a', state: 's1', expires_in_secs: 600 };
const offerWire = {
  provider_name: 'GitHub',
  provider_kind: 'github',
  federation_config_id: CONFIG_ID,
  external_account: 'ada@example.com',
  external_name: 'octo-ada',
  email: 'ada@example.com',
  org_slug: 'acme',
  tenant_slug: 'main',
  expires_in_secs: 899,
};

function freshSecrets() {
  return {
    password: freshSecret(),
    stepUp: freshSecret(),
    invitation: freshSecret(),
    code: freshSecret(),
    idToken: freshSecret(),
    nonce: freshSecret(),
    offer: freshSecret(),
  };
}

/** Every new operation, its success answer and the body it must send. */
function operations(s: ReturnType<typeof freshSecrets>) {
  const token = LinkProof.stepUpToken(new Sensitive(s.stepUp));
  const password = LinkProof.password(new Sensitive(s.password));
  return [
    { name: 'step-up start', method: 'post' as const, path: `${LINKS}/step-up/start`, ok: started,
      call: (c: AxiamClient) => c.startProviderLinkStepUp(LINK_ID, CALLBACK),
      body: { link_id: LINK_ID, redirect_uri: CALLBACK } },
    { name: 'step-up complete', method: 'post' as const, path: `${LINKS}/step-up/complete`, ok: { step_up_token: s.stepUp, expires_in_secs: 300 },
      call: (c: AxiamClient) => c.completeProviderLinkStepUp('s1', new Sensitive(s.code)),
      body: { state: 's1', code: s.code } },
    { name: 'start with a token', method: 'post' as const, path: `${LINKS}/start`, ok: started,
      call: (c: AxiamClient) => c.startProviderLinkWithProof(CONFIG_ID, CALLBACK, token),
      body: { federation_config_id: CONFIG_ID, redirect_uri: CALLBACK, step_up_token: s.stepUp } },
    { name: 'start with a password', method: 'post' as const, path: `${LINKS}/start`, ok: started,
      call: (c: AxiamClient) => c.startProviderLinkWithProof(CONFIG_ID, CALLBACK, password, new Sensitive(s.invitation)),
      body: { federation_config_id: CONFIG_ID, redirect_uri: CALLBACK, current_password: s.password, invitation_token: s.invitation } },
    { name: 'unlink with a token', method: 'delete' as const, path: `${LINKS}/${LINK_ID}`, ok: undefined,
      call: (c: AxiamClient) => c.unlinkProviderWithProof(LINK_ID, token),
      body: { step_up_token: s.stepUp } },
    { name: 'unlink with a password', method: 'delete' as const, path: `${LINKS}/${LINK_ID}`, ok: undefined,
      call: (c: AxiamClient) => c.unlinkProviderWithProof(LINK_ID, password),
      body: { current_password: s.password } },
    { name: 'native start', method: 'post' as const, path: `${LINKS}/native/start`,
      ok: { state: 'n1', nonce: s.nonce, nonce_sha256: 'ab'.repeat(32), expires_in_secs: 600 },
      call: (c: AxiamClient) => c.startNativeProviderLink('corp-google'),
      body: { provider: 'corp-google' } },
    { name: 'native with a state', method: 'post' as const, path: `${LINKS}/native`, ok: linked,
      call: (c: AxiamClient) => c.linkProviderIdTokenWithProof('corp-google', new Sensitive(s.idToken), new Sensitive(s.nonce), token, 'n1'),
      body: { provider: 'corp-google', id_token: s.idToken, nonce: s.nonce, step_up_token: s.stepUp, state: 'n1' } },
    { name: 'native without a state', method: 'post' as const, path: `${LINKS}/native`, ok: linked,
      call: (c: AxiamClient) => c.linkProviderIdTokenWithProof('corp-google', s.idToken, s.nonce, password),
      body: { provider: 'corp-google', id_token: s.idToken, nonce: s.nonce, current_password: s.password } },
    { name: 'offer', method: 'post' as const, path: OFFER, ok: offerWire,
      call: (c: AxiamClient) => c.getProviderLinkOffer(new Sensitive(s.offer)),
      body: { offer: s.offer } },
    { name: 'offer decline', method: 'post' as const, path: `${OFFER}/decline`, ok: undefined,
      call: (c: AxiamClient) => c.declineProviderLinkOffer(new Sensitive(s.offer)),
      body: { offer: s.offer } },
    { name: 'offer accept', method: 'post' as const, path: `${LINKS}/offer/complete`, ok: linked,
      call: (c: AxiamClient) => c.acceptProviderLinkOffer(new Sensitive(s.offer)),
      body: { offer: s.offer } },
    { name: 'offer accept with a password', method: 'post' as const, path: `${LINKS}/offer/complete`, ok: linked,
      call: (c: AxiamClient) => c.acceptProviderLinkOffer(s.offer, password),
      body: { offer: s.offer, current_password: s.password } },
    { name: 'offer accept with a token', method: 'post' as const, path: `${LINKS}/offer/complete`, ok: linked,
      call: (c: AxiamClient) => c.acceptProviderLinkOffer(s.offer, token),
      body: { offer: s.offer, step_up_token: s.stepUp } },
  ];
}

const status = (op: { ok: unknown }) => (op.ok === undefined ? 204 : 200);

describe('requests', () => {
  it('each operation sends exactly its members: one proof at most, no null, no unstated state', async () => {
    for (const op of operations(freshSecrets())) {
      mount(op.method, op.path, status(op), op.ok);
      await op.call(client());
      expect(seen, op.name).toHaveLength(1);
      expect(seen[0]!.method.toLowerCase(), op.name).toBe(op.method);
      expect(seen[0]!.path, op.name).toBe(op.path);
      expect(isSame(seen[0]!.json, op.body), op.name).toBe(true);
      server.resetHandlers();
      seen = [];
    }
  });
});

/** Same members, whatever their order. A boolean, so that a failure prints no secret. */
function isSame(a: unknown, b: Record<string, unknown>): boolean {
  const left = a as Record<string, unknown>;
  const keys = Object.keys(left).sort();
  return keys.join() === Object.keys(b).sort().join() && keys.every((k) => left[k] === b[k]);
}

describe('answers', () => {
  it('step-up and native start decode; the token and the nonce are Sensitive', async () => {
    const s = freshSecrets();
    mount('post', `${LINKS}/step-up/start`, 200, started);
    expect(await client().startProviderLinkStepUp(LINK_ID, CALLBACK)).toEqual({
      authorizeUrl: 'https://idp.example/a',
      state: 's1',
      expiresInSecs: 600,
    });
    mount('post', `${LINKS}/step-up/complete`, 200, { step_up_token: s.stepUp, expires_in_secs: 300 });
    const proof = await client().completeProviderLinkStepUp('s1', s.code);
    expect(proof.expiresInSecs).toBe(300);
    expect(proof.stepUpToken).toBeInstanceOf(Sensitive);
    expect(proof.stepUpToken.expose() === s.stepUp).toBe(true);
    mount('post', `${LINKS}/native/start`, 200, { state: 'n1', nonce: s.nonce, nonce_sha256: 'cd'.repeat(32), expires_in_secs: 600 });
    const native = await client().startNativeProviderLink(CONFIG_ID);
    expect(native).toMatchObject({ state: 'n1', nonceSha256: 'cd'.repeat(32), expiresInSecs: 600 });
    expect(native.nonce.expose() === s.nonce).toBe(true);
  });

  it('an offer decodes with and without its optional members', async () => {
    mount('post', OFFER, 200, offerWire);
    expect(await client().getProviderLinkOffer(freshSecret())).toEqual({
      providerName: 'GitHub',
      providerKind: 'github',
      federationConfigId: CONFIG_ID,
      externalAccount: 'ada@example.com',
      externalName: 'octo-ada',
      email: 'ada@example.com',
      orgSlug: 'acme',
      tenantSlug: 'main',
      expiresInSecs: 899,
    });
    const { external_name: _name, tenant_slug: _slug, ...bare } = offerWire;
    mount('post', OFFER, 200, bare);
    const offer = await client().getProviderLinkOffer(freshSecret());
    expect(offer).not.toHaveProperty('externalName');
    expect(offer).not.toHaveProperty('tenantSlug');
  });

  it('the list says how changes are confirmed: known, unknown and missing values', async () => {
    mount('get', LINKS, 200, { links: [linkWire], providers: [], step_up: 'unavailable', first_password: 'verify_email_first' });
    const known = await client().listMyProviderLinks();
    expect(known.stepUp).toBe('unavailable');
    expect(known.firstPassword).toBe('verify_email_first');
    expect(known.links[0]!.canStepUp).toBe(false);

    mount('get', LINKS, 200, { links: [{ ...linkWire, can_step_up: true }], providers: [], step_up: 'carrier_pigeon', first_password: 'by_post' });
    const unknown = await client().listMyProviderLinks();
    expect(unknown.stepUp).toBe('carrier_pigeon');
    expect(unknown.firstPassword).toBe('by_post');
    expect(unknown.links[0]!.canStepUp).toBe(true);

    const { can_step_up: _can, ...old } = linkWire;
    mount('get', LINKS, 200, { links: [old], providers: [] });
    const missing = await client().listMyProviderLinks();
    expect(missing.stepUp).toBeUndefined();
    expect(missing.firstPassword).toBeUndefined();
    expect(missing.links[0]!.canStepUp).toBeUndefined();
  });

  it('managed: true, false, and false for a server that does not send it', async () => {
    for (const [wire, expected] of [[{ managed: true }, true], [{ managed: false }, false], [{}, false], [{ managed: null }, false]] as const) {
      mount('get', LINKS, 200, { links: [linkWire], providers: [], step_up: 'password', ...wire });
      expect((await client().listMyProviderLinks()).managed).toBe(expected);
    }
  });

  it('managed refuses nothing here: a start with an invitation is still sent', async () => {
    mount('get', LINKS, 200, { links: [linkWire], providers: [], step_up: 'password', managed: true });
    mount('post', `${LINKS}/start`, 200, started);
    const c = client();
    expect((await c.listMyProviderLinks()).managed).toBe(true);
    await c.startProviderLink(CONFIG_ID, CALLBACK, new Sensitive(freshSecret()), new Sensitive(freshSecret()));
    expect(seen.map((r) => r.path)).toEqual([LINKS, `${LINKS}/start`]);
    expect(seen[1]!.json).toHaveProperty('invitation_token');
  });

  // A proxy's page, or JSON of another shape, with status 200.
  it('a 200 that is not the expected answer is a NetworkError without the body', async () => {
    const s = freshSecrets();
    const ops = [
      ...operations(s),
      { name: 'list', method: 'get' as const, path: LINKS, ok: {}, call: (c: AxiamClient) => c.listMyProviderLinks() },
      { name: 'start', method: 'post' as const, path: `${LINKS}/start`, ok: started,
        call: (c: AxiamClient) => c.startProviderLink(CONFIG_ID, CALLBACK, s.password) },
      { name: 'complete', method: 'post' as const, path: `${LINKS}/complete`, ok: linked,
        call: (c: AxiamClient) => c.completeProviderLink('s1', s.code) },
    ].filter((op) => op.ok !== undefined);
    const marker = freshId();
    for (const op of ops) {
      const bodies: string[] = [`<html>${marker}</html>`, 'null', `["${marker}"]`];
      if (op.name !== 'list') bodies.push('{}', JSON.stringify({ ...op.ok, ...Object.fromEntries(Object.keys(op.ok!).map((k) => [k, null])), x: marker }));
      for (const body of bodies) {
        server.use(http[op.method](`${BASE_URL}${op.path}`, () => new HttpResponse(body, { status: 200, headers: { 'Content-Type': 'text/html' } })));
        const err = await op.call(client()).then(() => undefined, (e: unknown) => e);
        expect(err, `${op.name} ${body.slice(0, 5)}`).toBeInstanceOf(NetworkError);
        expect(exhaustiveErrorRenderings(err).includes(marker), op.name).toBe(false);
        server.resetHandlers();
      }
    }
  });
});

const REFUSALS: Array<{ status: number; type: new (...args: never[]) => Error; body: Record<string, unknown> }> = [
  { status: 400, type: ValidationError, body: { error: 'validation_error', message: 'use your current password' } },
  { status: 401, type: AuthError, body: { error: 'authentication_failed', message: 'wrong' } },
  { status: 401, type: AuthError, body: { error: 'authentication_failed', message: 'gone', reason_code: 'link_offer_invalid' } },
  { status: 403, type: AuthzError, body: { error: 'step_up_required', message: 'Sign in again.' } },
  { status: 403, type: AuthzError, body: { error: 'step_up_required', message: 'Enter it.', reason_code: 'current_password' } },
  ...['provider_cannot_prove_sign_in', 'sign_in_time_missing', 'sign_in_too_old', 'managed_by_provider'].map((reason_code) => ({
    status: 403,
    type: AuthzError,
    body: { error: 'step_up_unavailable', message: 'Not with this provider.', reason_code },
  })),
  { status: 404, type: NotFoundError, body: { error: 'not_found', message: 'none' } },
  { status: 409, type: ConflictError, body: { error: 'conflict', message: 'other', reason_code: 'signed_in_to_another_account' } },
  { status: 409, type: ConflictError, body: { error: 'conflict', message: 'elsewhere' } },
  { status: 429, type: NetworkError, body: { error: 'rate_limit_exceeded', message: 'too many' } },
  { status: 307, type: NetworkError, body: {} },
];

describe('refusals', () => {
  it.each(REFUSALS)('$status $body.error $body.reason_code: one request, no refresh, the codes exposed', async (row) => {
    for (const op of operations(freshSecrets())) {
      mount(op.method, op.path, row.status, row.body);
      const err = await op.call(client()).then(() => undefined, (e: unknown) => e);
      expect(err, op.name).toBeInstanceOf(row.type);
      expect(seen, op.name).toHaveLength(1);
      expect(refreshes, op.name).toBe(0);
      if (row.status === 401) expect((err as AuthError).reasonCode).toBe(row.body.reason_code);
      if (row.status === 403 || row.status === 409) {
        const refusal = err as AuthzError;
        expect(refusal.error).toBe(row.body.error);
        expect(refusal.reasonCode).toBe(row.body.reason_code);
        expect(refusal.serverMessage).toBe(row.body.message);
        expect(refusal.message).toContain(row.body.message);
        expect(refusal.linkOffer).toBeUndefined();
      }
      server.resetHandlers();
      seen = [];
    }
  });

  it('a body without codes, or with other types, leaves the members unset', async () => {
    mount('post', `${LINKS}/start`, 403, { error: 7, reason_code: null, link_offer: 5 });
    const err = await client()
      .startProviderLinkWithProof(CONFIG_ID, CALLBACK, LinkProof.password(freshSecret()))
      .catch((e: unknown) => e as AuthzError);
    expect(err).toBeInstanceOf(AuthzError);
    expect(err).toMatchObject({ error: undefined, reasonCode: undefined, linkOffer: undefined });
  });
});

describe('one cookie jar, a real loopback server', () => {
  const BINDING = `axiam_fed_bind=${freshId()}`;
  const cookies: Record<string, string> = {};
  let real: Server;
  let base = '';
  let offer = '';

  beforeAll(async () => {
    server.close();
    const answers: Record<string, [number, unknown]> = {
      [`${LINKS}/step-up/start`]: [200, started],
      [`${LINKS}/step-up/complete`]: [200, { step_up_token: 't', expires_in_secs: 300 }],
      '/api/v1/auth/federation/oidc/start': [200, started],
      [`${OFFER}/decline`]: [204, undefined],
      [OFFER]: [200, offerWire],
      '/api/v1/auth/login': [200, { user: { id: freshId() }, session_id: freshId(), expires_in: 900 }],
      [`${LINKS}/offer/complete`]: [200, linked],
    };
    real = createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        const path = new URL(req.url ?? '/', 'http://x').pathname;
        cookies[path] = req.headers.cookie ?? '';
        const headers: Record<string, string | string[]> = { 'content-type': 'application/json' };
        if (path.endsWith('/start')) headers['set-cookie'] = `${BINDING}; Path=/; HttpOnly; SameSite=Strict`;
        if (path === '/api/v1/auth/login') {
          headers['set-cookie'] = [`axiam_access=${freshSecret()}; Path=/; HttpOnly`, `axiam_csrf=${freshSecret()}; Path=/`];
        }
        const [code, body] = path === '/api/v1/auth/federation/oidc/callback'
          ? [409, { error: 'conflict', message: 'an account with this address exists', link_offer: offer }]
          : (answers[path] ?? [404, {}]);
        res.writeHead(code as number, headers);
        res.end(body === undefined ? undefined : JSON.stringify(body));
      });
    });
    await new Promise<void>((resolve) => real.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(real.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await new Promise<void>((resolve) => real.close(() => resolve()));
    server.listen({ onUnhandledFrame: 'error' });
  });

  it('the step-up completion presents the cookie of its start', async () => {
    const options = { baseUrl: base, tenantId: TENANT_ID, orgId: ORG_ID };
    const c = new AxiamClient(options, createNodeSession(options));
    c.session.authenticated = true;
    await c.startProviderLinkStepUp(LINK_ID, CALLBACK);
    await c.completeProviderLinkStepUp('s1', freshSecret());
    expect(cookies[`${LINKS}/step-up/complete`]).toContain(BINDING);
  });

  it('409 with an offer, describe, ordinary login, accept: the cookie is on every one', async () => {
    offer = freshSecret();
    const options = { baseUrl: base, tenantId: TENANT_ID, orgId: ORG_ID };
    const session = createNodeSession(options);
    const c = new AxiamClient(options, session);
    const oidc = new OidcClient(session, { clientId: 'web' });

    await oidc.ssoStart({ federationConfigId: CONFIG_ID, redirectUri: CALLBACK });
    const err = await oidc.ssoComplete({ state: 's1', code: 'c1' }).then(() => undefined, (e: unknown) => e);
    expect(err).toBeInstanceOf(AuthzError);
    const token = (err as AuthzError).linkOffer!;
    expect(token.expose() === offer).toBe(true);
    assertNoFragment(exhaustiveErrorRenderings(err), offer, 'the 409');

    await c.getProviderLinkOffer(token);
    expect(cookies[OFFER]).toContain(BINDING);
    await c.login('ada', freshSecret());
    await c.acceptProviderLinkOffer(token);
    expect(cookies[`${LINKS}/offer/complete`]).toContain(BINDING);
    expect(cookies[`${LINKS}/offer/complete`]).toContain('axiam_access=');
    await c.declineProviderLinkOffer(token);
    expect(cookies[`${OFFER}/decline`]).toContain(BINDING);
  });
});

describe('sign-in errors', () => {
  const options = { baseUrl: BASE_URL, tenantId: TENANT_ID, orgId: ORG_ID };

  it.each([
    ['ssoComplete', '/api/v1/auth/federation/oidc/callback', (o: OidcClient) => o.ssoComplete({ state: 's', code: 'c' })],
    ['ssoCompleteOauth2', '/api/v1/auth/federation/oauth2/callback', (o: OidcClient) => o.ssoCompleteOauth2({ state: 's', code: 'c' })],
    ['ssoCompleteHandoff', '/api/v1/auth/federation/handoff', (o: OidcClient) => o.ssoCompleteHandoff({ code: 'c' })],
  ])('%s: a 409 stays AuthzError, with and without an offer', async (_name, path, call) => {
    const offer = freshSecret();
    const body = { error: 'conflict', message: 'exists' };
    mount('post', path, 409, { ...body, link_offer: offer });
    const with_ = await call(new OidcClient(createNodeSession(options), { clientId: 'web' })).then(() => undefined, (e: unknown) => e as AuthzError);
    expect(with_).toBeInstanceOf(AuthzError);
    expect(with_!.linkOffer!.expose() === offer).toBe(true);
    expect(with_!.message).toBe('exists');
    assertNoFragment(exhaustiveErrorRenderings(with_), offer);

    mount('post', path, 409, body);
    const without = await call(new OidcClient(createNodeSession(options), { clientId: 'web' })).then(() => undefined, (e: unknown) => e as AuthzError);
    expect(without).toBeInstanceOf(AuthzError);
    expect(without!.linkOffer).toBeUndefined();
  });
});

describe('secrets', () => {
  it('LinkProof shows neither its kind of content nor a public field', () => {
    const secret = freshSecret();
    for (const proof of [LinkProof.password(secret), LinkProof.stepUpToken(new Sensitive(secret))]) {
      assertNoFragment(renderings(proof), secret);
      expect(Object.keys(proof)).toEqual([]);
    }
  });

  it('no secret reaches a log, an error or a rendering of a result', async () => {
    const secrets = freshSecrets();
    const out: string[] = [];
    const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => {
        out.push(args.map((a) => String(a)).join(' '));
      }),
    );
    try {
      const telemetry: unknown[] = [];
      const c = new AxiamClient({ baseUrl: BASE_URL, tenantId: TENANT_ID, orgId: ORG_ID, telemetryHook: (e) => telemetry.push(e) });
      c.session.authenticated = true;
      for (const op of operations(secrets)) {
        mount(op.method, op.path, status(op), op.ok);
        out.push(renderings(await op.call(c)));
        server.resetHandlers();
        for (const row of [...REFUSALS, { status: 500, body: { message: 'boom' } }]) {
          mount(op.method, op.path, row.status, row.body);
          out.push(exhaustiveErrorRenderings(await op.call(c).then(() => undefined, (e: unknown) => e)));
          server.resetHandlers();
        }
        server.use(http[op.method](`${BASE_URL}${op.path}`, () => HttpResponse.error()));
        out.push(exhaustiveErrorRenderings(await op.call(c).then(() => undefined, (e: unknown) => e)));
        server.resetHandlers();
      }
      out.push(renderings(telemetry));
    } finally {
      spies.forEach((s) => s.mockRestore());
    }
    const haystack = out.join('\n');
    for (const [label, secret] of Object.entries(secrets)) assertNoFragment(haystack, secret, label);
  });
});
