// The browser persona: the platform owns the `httpOnly` cookies, and script can never read the
// access token. The tenant and organization a refresh needs come from the sign-in response.

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import { AxiamClient } from '../../src/rest/client.js';

const BASE_URL = 'https://axiam-refresh-identifiers.test';
let refreshBodies: unknown[] = [];

const user = {
  id: 'u',
  username: 'u',
  email: 'a@example.test',
  tenant_id: 't-1',
  org_id: 'o-1',
};
const signedIn = () => HttpResponse.json({ user, session_id: 's', expires_in: 900 });

const server = setupServer(
  http.post(`${BASE_URL}/api/v1/auth/login`, signedIn),
  http.post(`${BASE_URL}/api/v1/auth/mfa/verify`, signedIn),
  http.post(`${BASE_URL}/api/v1/auth/logout`, () => new HttpResponse(null, { status: 204 })),
  http.post(`${BASE_URL}/api/v1/auth/refresh`, async ({ request }) => {
    refreshBodies.push(await request.json());
    return HttpResponse.json({ expires_in: 900 });
  }),
);

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  refreshBodies = [];
});
afterAll(() => server.close());

const client = () => new AxiamClient({ baseUrl: BASE_URL, tenantSlug: 'acme', orgSlug: 'acme' });

describe('refresh identifiers in the browser persona', () => {
  it.each([
    ['login', (c: AxiamClient) => c.login('a@example.test', 'pw')],
    ['verifyMfa', (c: AxiamClient) => c.verifyMfa('mfa', '123456')],
  ] as const)('keeps them from %s, with slugs configured', async (_kind, signIn) => {
    const c = client();
    await signIn(c);
    await c.refresh();

    expect(refreshBodies).toEqual([{ tenant_id: 't-1', org_id: 'o-1' }]);
  });

  it('forgets them at logout and sends no refresh afterwards', async () => {
    const c = client();
    await c.login('a@example.test', 'pw');
    await c.logout();

    expect(c.session.buildRefreshBody()).toEqual({});
    await expect(c.refresh()).rejects.toBeInstanceOf(AuthError);
    expect(refreshBodies).toEqual([]);
  });
});
