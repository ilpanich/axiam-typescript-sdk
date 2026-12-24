// CONTRACT.md §10.1 "Rule 6 at start-up" and rule 14, §11.2 rule 12 (contract 1.75 draft): a guard
// states its audience, and a UMA permission token (RPT) is not a sign-in.

import express from 'express';
import Fastify from 'fastify';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { exportJWK, generateKeyPair, SignJWT, type JWTPayload } from 'jose';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Reflector } from '@nestjs/core';
import { AuthError } from '../../src/core/index.js';
import { ValidationError } from '../../src/management/errors.js';
import { createVerifier, JWKS_PATH } from '../../src/node/jwks.js';
import { createNodeSession } from '../../src/node/session.js';
import { AxiamClient } from '../../src/rest/client.js';
import { authenticateRequest, type VerifiableSession } from '../../src/middleware/verifyCore.js';
import {
  axiamMiddleware,
  requireAccess,
  requireAuth,
  requireRole,
  requireScope,
} from '../../src/middleware/express.js';
import {
  axiamPlugin,
  requireAccessHook,
  requireAuthHook,
  requireRoleHook,
  requireScopeHook,
} from '../../src/middleware/fastify.js';
import { AxiamGuard } from '../../src/nestjs/guard.js';
import { RequireAccess, RequireRole, RequireScope } from '../../src/nestjs/decorators.js';

const BASE_URL = 'https://axiam-policy.test';
const KID = 'policy-kid';
const TENANT = '11111111-2222-3333-4444-555555555555';
const RESOURCE = '99999999-8888-7777-6666-55555555abcd';

const server = setupServer();
let signingKey: CryptoKey;

beforeAll(async () => {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
  signingKey = privateKey;
  const jwk = { ...(await exportJWK(publicKey)), kid: KID, alg: 'EdDSA' };
  server.use(http.get(`${BASE_URL}${JWKS_PATH}`, () => HttpResponse.json({ keys: [jwk] })));
  server.listen({ onUnhandledFrame: 'error' });
  server.use(http.get(`${BASE_URL}${JWKS_PATH}`, () => HttpResponse.json({ keys: [jwk] })));
});
afterAll(() => server.close());

const now = () => Math.floor(Date.now() / 1000);

function sign(claims: JWTPayload = {}, header: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT({ sub: 'user-1', tenant_id: TENANT, aud: 'axiam:user', exp: now() + 600, ...claims })
    .setProtectedHeader({ alg: 'EdDSA', kid: KID, ...header })
    .sign(signingKey);
}

function session(overrides: Partial<VerifiableSession> = {}): VerifiableSession {
  return { jwksVerifier: createVerifier(BASE_URL), tenantHeaderValue: TENANT, ...overrides };
}

const FACTORIES: Array<[string, (s: VerifiableSession) => unknown]> = [
  ['axiamMiddleware', axiamMiddleware],
  ['requireAuth', requireAuth],
  ['axiamPlugin', axiamPlugin],
  ['requireAuthHook', requireAuthHook],
];

function refusal(fn: () => unknown): string {
  let thrown: unknown;
  try {
    fn();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(ValidationError);
  return (thrown as Error).message;
}

describe('Rule 6 at start-up', () => {
  describe.each(FACTORIES)('%s', (_name, factory) => {
    it.each([
      ['nothing', {}],
      ['an empty string', { expectedAudience: '' }],
      ['a blank string', { expectedAudience: '  ' }],
      ['an empty list', { expectedAudience: [] }],
      ['a list holding ""', { expectedAudience: [''] }],
      ['a list with a blank member', { expectedAudience: ['axiam:user', ''] }],
    ])('refuses %s and names both options', (_label, options) => {
      const message = refusal(() => factory(session(options)));
      expect(message).toContain('expectedAudience');
      expect(message).toContain('acceptAnyTenantAudience');
    });

    it('refuses an audience together with the opt-out', () => {
      const message = refusal(() =>
        factory(session({ expectedAudience: 'axiam:user', acceptAnyTenantAudience: true })),
      );
      expect(message).toContain('expectedAudience');
      expect(message).toContain('acceptAnyTenantAudience');
    });

    it('refuses the opt-out together with resourceMetadataUrl', () => {
      refusal(() =>
        factory(
          session({
            acceptAnyTenantAudience: true,
            resourceMetadataUrl: 'https://api.example.com/.well-known/oauth-protected-resource',
          }),
        ),
      );
    });

    it('starts with an audience, several, or the opt-out', () => {
      expect(() => factory(session({ expectedAudience: 'axiam:user' }))).not.toThrow();
      expect(() => factory(session({ expectedAudience: ['axiam:user', 'axiam:m2m'] }))).not.toThrow();
      expect(() => factory(session({ acceptAnyTenantAudience: true }))).not.toThrow();
    });
  });

  it('a public verify function refuses the call for a valid token, not as an authentication failure', async () => {
    const token = await sign();
    const s = session();
    const direct = s.jwksVerifier.verifyAccessToken(token, { expectedTenantId: TENANT });
    await expect(direct).rejects.toBeInstanceOf(ValidationError);
    const guard = authenticateRequest(s, token);
    await expect(guard).rejects.toBeInstanceOf(ValidationError);
    await expect(authenticateRequest(s, 'not-a-token')).rejects.toBeInstanceOf(ValidationError);
  });

  it('admits either of two audiences and refuses a third', async () => {
    const s = session({ expectedAudience: ['axiam:user', 'https://mcp.example.com'] });
    for (const aud of ['axiam:user', 'https://mcp.example.com', ['x', 'axiam:user']]) {
      await expect(authenticateRequest(s, await sign({ aud }))).resolves.toBeDefined();
    }
    await expect(authenticateRequest(s, await sign({ aud: 'axiam:m2m' }))).rejects.toBeInstanceOf(AuthError);
  });

  it('with the opt-out admits any audience of the tenant and nothing else', async () => {
    const s = session({ acceptAnyTenantAudience: true });
    for (const aud of ['axiam:user', 'axiam:m2m', 'anything']) {
      await expect(authenticateRequest(s, await sign({ aud }))).resolves.toBeDefined();
    }
    await expect(authenticateRequest(s, await sign({ aud: undefined }))).resolves.toBeDefined();
    for (const bad of [
      await sign({ tenant_id: 'another-tenant' }),
      await sign({ exp: now() - 600 }),
      await sign({}, { typ: 'JWT' }),
    ]) {
      await expect(authenticateRequest(s, bad)).rejects.toBeInstanceOf(AuthError);
    }
  });

  it('a client with no guard needs neither option', () => {
    expect(() => new AxiamClient({ baseUrl: BASE_URL, tenantId: TENANT })).not.toThrow();
  });

  it('createNodeSession carries the options to the guard', () => {
    const s = createNodeSession({
      baseUrl: BASE_URL,
      tenantId: TENANT,
      expectedAudience: ['axiam:user'],
      acceptPermissionTokens: true,
    });
    expect(s.expectedAudience).toEqual(['axiam:user']);
    expect(s.acceptPermissionTokens).toBe(true);
    expect(() => axiamMiddleware(s)).not.toThrow();
    expect(() => axiamMiddleware(createNodeSession({ baseUrl: BASE_URL, tenantId: TENANT, acceptAnyTenantAudience: true }))).not.toThrow();
  });
});

const entry = { resource_id: RESOURCE, resource_scopes: ['read'], exp: now() + 600 };
const RPT_SHAPES: Array<[string, unknown]> = [
  ['one valid entry', [entry]],
  ['[]', []],
  ['null', null],
  ['a string', 'read'],
  ['a malformed entry', [entry, { resource_id: 'nope', resource_scopes: [], exp: 1 }]],
];
const MALFORMED: Array<[string, unknown]> = [
  ...RPT_SHAPES.slice(2),
  ['an object', {}],
  ['a non-UUID id', [{ ...entry, resource_id: 'x' }]],
  ['non-string scopes', [{ ...entry, resource_scopes: [1] }]],
  ['no exp', [{ resource_id: RESOURCE, resource_scopes: [] }]],
  ['a negative exp', [{ ...entry, exp: -1 }]],
  ['an exp past the year 9999', [{ ...entry, exp: 253_402_300_800 }]],
  ['a string exp', [{ ...entry, exp: '1700000000' }]],
  ['a null entry', [null]],
];

describe('rule 14: a permission token is not a sign-in', () => {
  it.each(RPT_SHAPES)('refuses %s by default, also under the audience opt-out', async (_l, permissions) => {
    const token = await sign({ permissions });
    for (const s of [session({ expectedAudience: 'axiam:user' }), session({ acceptAnyTenantAudience: true })]) {
      await expect(authenticateRequest(s, token)).rejects.toBeInstanceOf(AuthError);
      await expect(
        s.jwksVerifier.verifyAccessToken(token, {
          expectedTenantId: TENANT,
          expectedAudience: s.expectedAudience,
          acceptAnyTenantAudience: s.acceptAnyTenantAudience,
        }),
      ).rejects.toBeInstanceOf(AuthError);
    }
  });

  const optIn = () => session({ expectedAudience: 'axiam:user', acceptPermissionTokens: true });

  it('accepts a fractional entry exp and rounds it down (RFC 7519)', async () => {
    const exp = now() + 600;
    const identity = await authenticateRequest(optIn(), await sign({ permissions: [{ ...entry, exp: exp + 0.5 }] }));
    expect(identity.permissions).toEqual([{ resourceId: RESOURCE, resourceScopes: ['read'], exp }]);
  });

  it('with the opt-in admits a well-formed list and shows it on the identity', async () => {
    const identity = await authenticateRequest(optIn(), await sign({ permissions: [entry], roles: ['admin'], scope: 'admin' }));
    expect(identity.permissions).toEqual([{ resourceId: RESOURCE, resourceScopes: ['read'], exp: entry.exp }]);
    expect(identity.roles).toBeUndefined();
    expect(identity.scopes).toBeUndefined();
    const empty = await authenticateRequest(optIn(), await sign({ permissions: [] }));
    expect(empty.permissions).toEqual([]);
    const expired = await authenticateRequest(optIn(), await sign({ permissions: [{ ...entry, exp: now() - 120 }] }));
    expect(expired.permissions).toEqual([]);
  });

  it.each(MALFORMED)('with the opt-in still refuses %s', async (_l, permissions) => {
    await expect(authenticateRequest(optIn(), await sign({ permissions }))).rejects.toBeInstanceOf(AuthError);
  });

  it('with the opt-in still applies the audience, and marks no ordinary token', async () => {
    await expect(
      authenticateRequest(optIn(), await sign({ permissions: [entry], aud: 'axiam:m2m' })),
    ).rejects.toBeInstanceOf(AuthError);
    expect((await authenticateRequest(optIn(), await sign())).permissions).toBeUndefined();
  });

  it('a caller-supplied verifier cannot let an RPT through', async () => {
    const s = session({
      expectedAudience: 'axiam:user',
      jwksVerifier: {
        verifyAccessToken: async () => ({ sub: 'user-1', tenant_id: TENANT, permissions: [] }) as never,
        verifySignatureOnlyUnchecked: async () => ({}) as never,
      },
    });
    await expect(authenticateRequest(s, await sign())).rejects.toBeInstanceOf(AuthError);
  });

  it('the Express guard answers 401 by default and 200 with the opt-in', async () => {
    for (const [s, status] of [
      [session({ expectedAudience: 'axiam:user' }), 401],
      [optIn(), 200],
    ] as const) {
      const app = express();
      app.get('/x', axiamMiddleware(s), (_q, res) => void res.json({}));
      const listener = app.listen(0, '127.0.0.1');
      await new Promise((r) => listener.once('listening', r));
      const { port } = listener.address() as { port: number };
      server.use(http.get(`http://127.0.0.1:${port}/x`, () => undefined));
      const res = await fetch(`http://127.0.0.1:${port}/x`, {
        headers: { authorization: `Bearer ${await sign({ permissions: [entry] })}` },
      });
      expect(res.status).toBe(status);
      listener.close();
    }
  });
});

// §11.2 rule 12: what each helper does with an RPT identity.
describe('§11 helpers on an RPT identity', () => {
  const rpt = {
    userId: 'user-1',
    tenantId: TENANT,
    roles: ['admin'],
    scopes: ['admin'],
    permissions: [
      { resourceId: RESOURCE, resourceScopes: ['read'], exp: now() + 600 },
      { resourceId: RESOURCE, resourceScopes: ['write'], exp: now() - 600 },
    ],
  };
  const checkAccess = vi.fn(async () => ({ allowed: true }));
  const authz = () => ({ ...session({ expectedAudience: 'axiam:user' }), authzClient: { checkAccess } });

  async function express_(handler: ReturnType<typeof requireRole>): Promise<number> {
    let status = 0;
    const res = {
      status: (code: number) => ((status = code), res),
      json: () => res,
      setHeader: () => res,
    };
    await handler({ axiamUser: rpt, params: {}, headers: {} } as never, res as never, () => (status = 200));
    return status;
  }

  async function fastify_(hook: ReturnType<typeof requireRoleHook>): Promise<number> {
    const app = Fastify();
    app.get(
      '/x',
      { preHandler: [async (req) => void ((req as unknown as { axiamUser: unknown }).axiamUser = rpt), hook] },
      async () => ({}),
    );
    const res = await app.inject({ method: 'GET', url: '/x' });
    await app.close();
    return res.statusCode;
  }

  async function nest(decorator: MethodDecorator): Promise<number> {
    class C {
      h(): void {}
    }
    decorator(C.prototype, 'h', Object.getOwnPropertyDescriptor(C.prototype, 'h')!);
    const context = {
      getHandler: () => C.prototype.h,
      getClass: () => C,
      switchToHttp: () => ({ getRequest: () => ({ axiamUser: rpt, params: {} }) }),
    };
    try {
      await new AxiamGuard(new Reflector(), authz()).canActivate(context as never);
      return 200;
    } catch (err) {
      return (err as { getStatus(): number }).getStatus();
    }
  }

  const OTHER = '99999999-8888-7777-6666-000000000000';

  it.each([
    ['a covered pair', 'read', RESOURCE, 200, 1],
    ['the resource in upper case', 'read', RESOURCE.toUpperCase(), 200, 1],
    ['an action the entry does not list', 'delete', RESOURCE, 403, 0],
    ['another resource', 'read', OTHER, 403, 0],
    ['an expired entry', 'write', RESOURCE, 403, 0],
  ])('requireAccess: %s', async (_l, action, resource, status, calls) => {
    for (const run of [
      () => express_(requireAccess(authz(), action, resource)),
      () => fastify_(requireAccessHook(authz(), action, resource)),
      () => nest(RequireAccess(action, resource)),
    ]) {
      checkAccess.mockClear();
      expect(await run()).toBe(status);
      expect(checkAccess).toHaveBeenCalledTimes(calls);
    }
  });

  it('requireAccess: a covering entry does not override a deny, and a refusal carries the UMA challenge', async () => {
    checkAccess.mockResolvedValueOnce({ allowed: false });
    expect(await express_(requireAccess(authz(), 'read', RESOURCE))).toBe(403);
    const mint = vi.fn(async () => ({ expose: () => 't' }));
    const headers: string[] = [];
    const res = {
      status: () => res,
      json: () => res,
      setHeader: (_n: string, v: string) => headers.push(v),
    };
    await requireAccess(authz(), 'delete', RESOURCE, {
      umaChallenge: { realm: 'r', asUri: 'https://as', pat: 'p', mint: mint as never },
    })({ axiamUser: rpt, params: {}, headers: {} } as never, res as never, () => undefined);
    expect(mint).toHaveBeenCalledOnce();
    expect(headers[0]).toContain('UMA ');
  });

  it('requireRole and requireScope refuse, whatever the identity carries', async () => {
    for (const run of [
      () => express_(requireRole(authz(), 'admin')),
      () => express_(requireScope(authz(), 'admin')),
      () => fastify_(requireRoleHook(authz(), 'admin')),
      () => fastify_(requireScopeHook(authz(), 'admin')),
      () => nest(RequireRole('admin')),
      () => nest(RequireScope('admin')),
    ]) {
      expect(await run()).toBe(403);
    }
  });
});
