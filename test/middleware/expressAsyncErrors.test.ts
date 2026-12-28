// Express 4 does not observe a returned promise: a rejection from an async handler hangs the
// request. Every async handler of the Express adapter hands it to `next` instead.

import type { Request, RequestHandler, Response } from 'express';
import { describe, expect, it, vi } from 'vitest';
import { axiamMiddleware, oidcLoginHandlers, requireAccess } from '../../src/middleware/express.js';
import type { AuthzVerifiableSession } from '../../src/middleware/authzCore.js';
import type { OidcLoginOptions } from '../../src/middleware/oidcLoginCore.js';

/** A response whose every write fails, to make a handler throw. */
function brokenResponse(boom: unknown): Response {
  const fail = () => {
    throw boom;
  };
  return { setHeader: fail, append: fail, status: fail, redirect: fail, headersSent: false } as unknown as Response;
}

const session = {
  jwksVerifier: {},
  tenantHeaderValue: 'tenant',
  acceptAnyTenantAudience: true,
  authzClient: { checkAccess: async () => ({ allowed: true }) },
} as unknown as AuthzVerifiableSession;

const request = (extra: object = {}) => ({ headers: {}, query: {}, params: {}, method: 'GET', url: '/', ...extra }) as unknown as Request;

const handlers: Array<[string, () => RequestHandler]> = [
  ['axiamMiddleware', () => axiamMiddleware(session)],
  ['requireAccess', () => requireAccess(session, 'read', '00000000-0000-0000-0000-000000000001')],
  ['login', () => oidcLoginHandlers({ redirectUri: 'https://app.example.com/cb' } as OidcLoginOptions<Request>).login],
  [
    'callback',
    () =>
      oidcLoginHandlers({
        redirectUri: 'https://app.example.com/cb',
        client: {},
        store: {},
      } as unknown as OidcLoginOptions<Request>).callback,
  ],
];

describe.each(handlers)('Express %s', (_name, build) => {
  it('passes a throw to next and resolves', async () => {
    const boom = new Error('write failed');
    const next = vi.fn();
    await build()(request(), brokenResponse(boom), next);
    expect(next).toHaveBeenCalledExactlyOnceWith(boom);
  });

  it('never turns a thrown non-error into a bare next(), which would let the request through', async () => {
    const next = vi.fn();
    await build()(request(), brokenResponse(undefined), next);
    expect(next).toHaveBeenCalledOnce();
    expect(next.mock.calls[0]![0]).toBeInstanceOf(Error);
  });
});
