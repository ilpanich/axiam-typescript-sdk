// Contract 1.74, §5.2 rule 4 — `mfaConfirm` and `webauthnRegisterFinish` take
// an optional trailing `currentPassword`: sent when given, omitted when not,
// never rendered, and not replayed by the §9 guard after a `401`.
//
// Fixture passwords are generated at run time; none is a literal.

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { AxiamClient } from '../../src/rest/client.js';
import { AuthError, Sensitive } from '../../src/rest/index.js';
import { assertNoFragment, exhaustiveErrorRenderings, freshSecret } from '../redaction.js';
import { REGISTRATION_RESPONSE } from './webauthnFixtures.js';

const BASE_URL = 'https://axiam.test';
const MFA_CONFIRM = '/api/v1/auth/mfa/confirm';
const REGISTER_FINISH = '/api/v1/auth/webauthn/register/finish';

const server = setupServer();
let bodies: Array<Record<string, unknown>> = [];
let refreshes = 0;

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  bodies = [];
  refreshes = 0;
});
afterAll(() => server.close());

function client(): AxiamClient {
  const c = new AxiamClient({ baseUrl: BASE_URL, tenantSlug: 'acme' });
  c.session.authenticated = true;
  return c;
}

function mount(path: string, status: number, body: Record<string, unknown>): void {
  server.use(
    http.post(`${BASE_URL}${path}`, async ({ request }) => {
      bodies.push((await request.json()) as Record<string, unknown>);
      return HttpResponse.json(body, { status });
    }),
    http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
      refreshes += 1;
      return HttpResponse.json({});
    }),
  );
}

const credential = { id: 'c1', credential_id: 'cid', name: 'key', created_at: '2026-12-21T00:00:00Z' };

describe('mfaConfirm — current_password (§5.2 rule 4)', () => {
  it('omits it when not given and sends it when given', async () => {
    const password = freshSecret();
    mount(MFA_CONFIRM, 200, { mfa_enabled: true });
    expect(await client().mfaConfirm('123456')).toBe(true);
    expect(await client().mfaConfirm('123456', new Sensitive(password))).toBe(true);
    expect(bodies[0]).toEqual({ totp_code: '123456' });
    expect(bodies[1]).toEqual({ totp_code: '123456', current_password: password });
  });

  it('a 401 with it is AuthError after one request and no refresh, and carries no password', async () => {
    const password = freshSecret();
    mount(MFA_CONFIRM, 401, { message: 'invalid credentials' });
    const err = await client().mfaConfirm('123456', password).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AuthError);
    expect(bodies).toHaveLength(1);
    expect(refreshes).toBe(0);
    assertNoFragment(exhaustiveErrorRenderings(err), password, 'mfaConfirm error');
  });

  it('a 401 without it is not replayed either: the TOTP code is single-use', async () => {
    mount(MFA_CONFIRM, 401, { message: 'expired' });
    await expect(client().mfaConfirm('123456')).rejects.toBeInstanceOf(AuthError);
    expect(refreshes).toBe(0);
    expect(bodies).toHaveLength(1);
  });
});

describe('webauthnRegisterFinish — current_password (§5.2 rule 4)', () => {
  it('omits it when not given and sends it when given', async () => {
    const password = freshSecret();
    const stateToken = freshSecret();
    mount(REGISTER_FINISH, 200, credential);
    await client().webauthnRegisterFinish(stateToken, 'key', REGISTRATION_RESPONSE);
    await client().webauthnRegisterFinish(stateToken, 'key', REGISTRATION_RESPONSE, new Sensitive(password));
    expect(Object.keys(bodies[0]).sort()).toEqual(['credential_name', 'response', 'state_token']);
    expect(bodies[1].current_password).toBe(password);
  });

  it('a 401 with it is AuthError after one request and no refresh', async () => {
    const password = freshSecret();
    mount(REGISTER_FINISH, 401, { message: 'invalid credentials' });
    const err = await client()
      .webauthnRegisterFinish(freshSecret(), 'key', REGISTRATION_RESPONSE, password)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AuthError);
    expect(bodies).toHaveLength(1);
    expect(refreshes).toBe(0);
    assertNoFragment(exhaustiveErrorRenderings(err), password, 'webauthnRegisterFinish error');
  });
});
