// Small hardening of the security round: the deadline of a gRPC call, and which path of an MCP
// resource-metadata URL is served without a token.

import * as grpc from '@grpc/grpc-js';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { createOidcClient } from '../src/node/index.js';
import { BASE_URL, managementClient, mockServer, TENANT_ID } from './managementSupport.js';
import { axiamMiddleware } from '../src/middleware/express.js';
import { createVerifier } from '../src/node/jwks.js';

import { AuthzGrpcClient, buildAuthorizationServiceClient } from '../src/grpc/client.js';
import { isMetadataDocumentRequest, mcpGuardChallenges } from '../src/middleware/mcpCore.js';
import { collectPages } from '../src/management/page.js';
import { createNodeSession } from '../src/node/session.js';

const BASE = 'https://axiam.test';

/** The call options the client's interceptors produce. */
async function deadlineOf(options: { callTimeoutMs?: number }): Promise<unknown> {
  let seen: grpc.Interceptor[] = [];
  const session = createNodeSession({ baseUrl: BASE, tenantId: '11111111-1111-1111-1111-111111111111' });
  new AuthzGrpcClient(session, { baseUrl: BASE, ...options }, (url, credentials, interceptors) => {
    seen = interceptors;
    return buildAuthorizationServiceClient(url, credentials, interceptors);
  }).close();
  let deadline: unknown;
  const next = ((o: grpc.InterceptorOptions) => {
    deadline = o.deadline;
    return { start: () => {} };
  }) as unknown as grpc.NextCall;
  seen[0]!({} as grpc.InterceptorOptions, next);
  return deadline;
}

describe('gRPC call deadline', () => {
  it('defaults to the session request timeout and can be set', async () => {
    const now = Date.now();
    expect(await deadlineOf({})).toBeGreaterThanOrEqual(now + 30_000);
    expect(await deadlineOf({ callTimeoutMs: 500 })).toBeLessThan(now + 30_000);
    expect(await deadlineOf({ callTimeoutMs: 0 })).toBeUndefined();
  });
});

describe('the MCP metadata exemption', () => {
  it.each([
    ['/.well-known/oauth-protected-resource', true],
    ['/.well-known/oauth-protected-resource/mcp', true],
    ['/admin/users', false],
    ['/', false],
    ['/.well-known/oauth-protected-resource-not', false],
  ])('%s exempt: %s', (path, exempt) => {
    const challenges = mcpGuardChallenges(
      { resourceMetadataUrl: `https://h.example${path}`, expectedAudience: 'https://h.example' },
      'requireAuth',
    );
    expect(isMetadataDocumentRequest(challenges, 'GET', path)).toBe(exempt);
  });
});

describe('listAll', () => {
  it('ends with an error when a page carries no item list', async () => {
    await expect(
      collectPages({}, () => Promise.resolve({ items: 'abc', total: 10, offset: 0, limit: 3 } as never)),
    ).rejects.toThrow('no item list');
  });
});

describe('the Protection API', () => {
  it('sends the PAT as the only credential of a signed-in client, and refreshes nothing on 401', async () => {
    const seen: Array<Record<string, string | null>> = [];
    let refreshes = 0;
    mockServer().use(
      http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
        refreshes += 1;
        return HttpResponse.json({});
      }),
      http.get(`${BASE_URL}/uma2/rreg/resource_set`, ({ request }) => {
        const header = (name: string) => request.headers.get(name);
        seen.push({
          authorization: header('authorization'),
          cookie: header('cookie'),
          csrf: header('x-csrf-token'),
        });
        return new HttpResponse(null, { status: 401 });
      }),
    );
    const client = managementClient();
    await expect(createOidcClient(client.session, { clientId: 'c' }).umaListResources('the-pat')).rejects.toThrow();
    expect(seen).toEqual([{ authorization: 'Bearer the-pat', cookie: null, csrf: null }]);
    expect(refreshes).toBe(0);
  });
});

describe('a method override', () => {
  it('does not make a POST safe for the CSRF check', async () => {
    const handler = axiamMiddleware({
      jwksVerifier: createVerifier('https://127.0.0.1:9'),
      tenantId: TENANT_ID,
      tenantHeaderValue: TENANT_ID,
      expectedAudience: 'axiam:user',
    });
    let status = 0;
    const res = { status: (s: number) => ((status = s), res), json: () => res, setHeader: () => res };
    await handler(
      { method: 'GET', originalMethod: 'POST', url: '/', headers: { cookie: 'axiam_access=x' }, socket: {} } as never,
      res as never,
      () => {},
    );
    expect(status).toBe(403);
  });
});
