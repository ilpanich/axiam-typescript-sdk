// §12.4 rule 1 (contract 1.75): a JWK whose `alg` is null or not a string never reaches `jose`.
// Whether `jose` itself would pass such a key over is not something this SDK relies on.

import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createVerifier, JWKS_PATH } from '../../src/node/jwks.js';

const seen = vi.hoisted(() => [] as Array<Array<Record<string, unknown>>>);
vi.mock('jose', async (load) => {
  const jose = await load<typeof import('jose')>();
  return {
    ...jose,
    createLocalJWKSet: (set: Parameters<typeof jose.createLocalJWKSet>[0]) => {
      seen.push(set.keys as never);
      return jose.createLocalJWKSet(set);
    },
  };
});

const BASE = 'https://axiam-jwk-filter.test';
const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterAll(() => server.close());

describe('§12.4 rule 1: the keys handed to jose', () => {
  it('are those with a string alg, or none', async () => {
    const { publicKey, privateKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    const good = { ...(await exportJWK(publicKey)), kid: 'k1' };
    const keys = [good, { ...good, kid: 'a', alg: null }, { ...good, kid: 'b', alg: 5 }, { ...good, kid: 'c', alg: 'EdDSA' }];
    server.use(http.get(`${BASE}${JWKS_PATH}`, () => HttpResponse.json({ keys })));
    const token = await new SignJWT({ sub: 'u', tenant_id: 't', exp: Math.floor(Date.now() / 1000) + 60 })
      .setProtectedHeader({ alg: 'EdDSA', kid: 'k1' })
      .sign(privateKey);

    await createVerifier(BASE).verifyAccessToken(token, { expectedTenantId: 't', acceptAnyTenantAudience: true });

    expect(seen.at(-1)!.map((k) => k['kid'])).toEqual(['k1', 'c']);
  });
});
