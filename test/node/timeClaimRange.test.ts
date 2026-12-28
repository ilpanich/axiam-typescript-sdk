// Contract 1.75 draft, group D: every time claim on every path that verifies a signed token is a
// finite JSON number from 0 to 253402300799 (§10.1 "Time claims"), and an ID or logout token
// names its subject with a non-empty string (§12.4 rule 8, §12.7.3 rule 5).

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { CompactSign, exportJWK, generateKeyPair } from 'jose';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/index.js';
import { createVerifier, JWKS_PATH } from '../../src/node/jwks.js';
import { authenticateRequest, type VerifiableSession } from '../../src/middleware/verifyCore.js';
import { BASE_URL, CLIENT_ID, createClient, createMockState, discoveryHandler, ISSUER, jwksHandler } from './oidcTestKit.js';

const KID = 'time-kid';
const TENANT = 'tenant-alpha';
const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const now = () => Math.floor(Date.now() / 1000);

/** Raw JSON texts, so that `1e400` reaches the decoder as written. */
const BAD = ['-1', '253402300800', '1e300', '1e400', '"1700000000"', 'null', 'true', '[1]'];

async function serve(): Promise<(claims: Record<string, unknown>, raw?: Record<string, string>) => Promise<string>> {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
  const jwk = { ...(await exportJWK(publicKey)), kid: KID, alg: 'EdDSA' };
  server.use(
    discoveryHandler(createMockState()),
    jwksHandler(createMockState(), [jwk]),
    http.get(`${BASE_URL}${JWKS_PATH}`, () => HttpResponse.json({ keys: [jwk] })),
  );
  return (claims, raw = {}) => {
    const members = Object.entries(claims)
      .filter(([name]) => !(name in raw))
      .map(([name, value]) => `${JSON.stringify(name)}:${JSON.stringify(value)}`)
      .concat(Object.entries(raw).map(([name, text]) => `${JSON.stringify(name)}:${text}`));
    return new CompactSign(Buffer.from(`{${members.join(',')}}`))
      .setProtectedHeader({ alg: 'EdDSA', kid: KID })
      .sign(privateKey);
  };
}

const accessClaims = () => ({ sub: 'user-1', tenant_id: TENANT, aud: 'axiam:user', exp: now() + 600 });
const idClaims = () => ({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID, exp: now() + 600, iat: now() });
const logoutClaims = () => ({
  iss: ISSUER,
  aud: CLIENT_ID,
  sid: 'session-1',
  sub: 'user-1',
  jti: 'jti-1',
  iat: now(),
  exp: now() + 120,
  events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
});

const session = (): VerifiableSession => ({
  jwksVerifier: createVerifier(BASE_URL),
  tenantHeaderValue: TENANT,
  acceptAnyTenantAudience: true,
});
const access = (token: string) =>
  createVerifier(BASE_URL).verifyAccessToken(token, { expectedTenantId: TENANT, acceptAnyTenantAudience: true });
const idToken = (token: string) =>
  createVerifier(BASE_URL).verifyIdToken(token, { issuer: ISSUER, clientId: CLIENT_ID });
const logout = (token: string) => createClient().oidc.verifyLogoutToken(token);

// The raw verifier throws `jose`'s own error for what `jose` refuses; every other path throws AuthError.
const PATHS = [
  ['access token', accessClaims, access, Error],
  ['access token, unchecked primitive', accessClaims, (t: string) => createVerifier(BASE_URL).verifySignatureOnlyUnchecked(t), Error],
  ['guard', accessClaims, (t: string) => authenticateRequest(session(), t), AuthError],
  ['ID token', idClaims, idToken, AuthError],
  ['logout token', logoutClaims, logout, AuthError],
] as const;

describe.each(PATHS)('§10.1 time claims: %s', (_name, claims, verify, refusal) => {
  it('accepts the unaltered token (control)', async () => {
    const sign = await serve();
    await expect(verify(await sign(claims()))).resolves.toBeDefined();
  });

  it.each(['exp', 'nbf', 'iat'].flatMap((claim) => BAD.map((text) => [claim, text])))(
    'refuses %s: %s',
    async (claim, text) => {
      const sign = await serve();
      await expect(verify(await sign(claims(), { [claim!]: text! }))).rejects.toBeInstanceOf(refusal);
    },
  );

  it('accepts fractional values (RFC 7519)', async () => {
    const sign = await serve();
    const t = now();
    await expect(verify(await sign({ ...claims(), exp: t + 600.5, iat: t - 5.5, nbf: t - 5.5 }))).resolves.toBeDefined();
  });
});

describe('§12.4 rule 8: the ID token subject', () => {
  it.each(['""', '7', 'null', '["u"]'])('refuses sub: %s as invalid_signature', async (text) => {
    const sign = await serve();
    await expect(idToken(await sign(idClaims(), { sub: text }))).rejects.toMatchObject({
      reason: 'invalid_signature',
    });
  });

  it('refuses an absent sub', async () => {
    const sign = await serve();
    const { sub: _sub, ...rest } = idClaims();
    await expect(idToken(await sign(rest))).rejects.toMatchObject({ reason: 'invalid_signature' });
  });
});

describe('§12.7.3 rule 5: a logout token sid or sub', () => {
  it.each([
    ['sub', '""'],
    ['sub', '7'],
    ['sub', 'null'],
    ['sid', '""'],
    ['sid', '7'],
    ['sid', 'null'],
  ])('refuses %s: %s beside a good other one', async (claim, text) => {
    const sign = await serve();
    await expect(logout(await sign(logoutClaims(), { [claim]: text }))).rejects.toBeInstanceOf(AuthError);
  });
});
