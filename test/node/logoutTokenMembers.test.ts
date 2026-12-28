// CONTRACT.md §12.7.3 rules 5 and 6: a `sid` or `sub` that is present is a non-empty string even
// when the other one is good, and a future `nbf` is refused.

import { SignJWT } from 'jose';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import {
  CLIENT_ID,
  createClient,
  createMockState,
  discoveryHandler,
  generateSigningKey,
  ISSUER,
  jwksHandler,
} from './oidcTestKit.js';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

async function verify(extra: Record<string, unknown>): Promise<unknown> {
  const key = await generateSigningKey('logout-members');
  server.use(discoveryHandler(createMockState()), jwksHandler(createMockState(), [key.jwk]));
  const now = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({
    sid: 's-1',
    sub: 'user-1',
    jti: 'j-1',
    iss: ISSUER,
    aud: CLIENT_ID,
    iat: now,
    exp: now + 120,
    events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
    ...extra,
  })
    .setProtectedHeader({ alg: 'EdDSA', kid: key.kid })
    .sign(key.privateKey);
  return createClient().oidc.verifyLogoutToken(token);
}

describe('verifyLogoutToken members', () => {
  it('accepts the unchanged token', async () => {
    await expect(verify({})).resolves.toMatchObject({ sid: 's-1' });
  });

  it.each([
    { sub: '' },
    { sid: '' },
    { sid: '', sub: undefined },
    { sid: 7 },
    { sid: null },
    { sub: null },
  ])('refuses %j', async (extra) => {
    await expect(verify(extra)).rejects.toBeInstanceOf(AuthError);
  });

  it('refuses an nbf one hour ahead', async () => {
    await expect(verify({ nbf: Math.floor(Date.now() / 1000) + 3600 })).rejects.toBeInstanceOf(AuthError);
  });
});
