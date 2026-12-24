// CONTRACT.md §12.4 rule 1 a–e (contract 1.75 draft, CA-07): the JWK selected by `kid` decides the
// algorithm, on every path that verifies a signature: access token, ID token, logout token and SET.

import { randomUUID } from 'node:crypto';
import { http, HttpResponse } from 'msw';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createJwksVerifier, createVerifier, JWKS_PATH } from '../../src/node/jwks.js';
import { SsfReceiver, SSF_EVENT_TYPES } from '../../src/node/ssf.js';
import { AxiamClient } from '../../src/rest/client.js';
import {
  CLIENT_ID,
  createClient,
  createMockState,
  createServer,
  discoveryHandler,
  ISSUER,
  jwksHandler,
  signIdToken,
  signLogoutToken,
  type SigningKey,
} from './oidcTestKit.js';

const server = createServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const BASE = 'https://axiam-jwk.test';
let key: SigningKey;
let privateKey: CryptoKey;

beforeEach(async () => {
  const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
  privateKey = pair.privateKey;
  key = { privateKey, kid: 'k1', jwk: { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'EdDSA' } };
});

const AKP = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'pq', pub: 'AAAA' };

/** The published key with its `alg` member replaced (`undefined` removes it). */
function withAlg(alg: unknown): Record<string, unknown> {
  const jwk: Record<string, unknown> = { ...key.jwk, alg };
  if (alg === undefined) delete jwk.alg;
  return jwk;
}

/** Each path: publish `keys`, then verify one well-formed token signed by `key`. */
const PATHS: Array<[string, (keys: unknown[]) => Promise<unknown>]> = [
  [
    'access token',
    async (keys) => {
      server.use(http.get(`${BASE}${JWKS_PATH}`, () => HttpResponse.json({ keys })));
      const token = await new SignJWT({ sub: 'u', tenant_id: 't', exp: Math.floor(Date.now() / 1000) + 60 })
        .setProtectedHeader({ alg: 'EdDSA', kid: key.kid })
        .sign(privateKey);
      return createVerifier(BASE).verifyAccessToken(token, { expectedTenantId: 't', acceptAnyTenantAudience: true });
    },
  ],
  [
    'ID token',
    async (keys) => {
      const uri = `${BASE}/id-jwks`;
      server.use(http.get(uri, () => HttpResponse.json({ keys })));
      const token = await signIdToken(key, { audience: CLIENT_ID });
      return createJwksVerifier(uri).verifyIdToken(token, { issuer: ISSUER, clientId: CLIENT_ID });
    },
  ],
  [
    'logout token',
    async (keys) => {
      server.use(discoveryHandler(createMockState()), jwksHandler(createMockState(), keys as never));
      const token = await signLogoutToken(key, { typ: 'logout+jwt' });
      return createClient().oidc.verifyLogoutToken(token);
    },
  ],
  [
    'SET',
    async (keys) => {
      const jwksUri = `${BASE}/ssf-jwks`;
      server.use(http.get(jwksUri, () => HttpResponse.json({ keys })));
      const receiver = new SsfReceiver(new AxiamClient({ baseUrl: BASE, tenantId: randomUUID() }), {
        issuer: ISSUER,
        audience: 'rp',
        jwksUri,
      });
      const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
      const input = `${b64({ alg: 'EdDSA', typ: 'secevent+jwt', kid: key.kid })}.${b64({
        iss: ISSUER,
        aud: 'rp',
        iat: Math.floor(Date.now() / 1000),
        jti: randomUUID(),
        sub_id: { format: 'iss_sub' },
        events: { [SSF_EVENT_TYPES.SESSION_REVOKED]: {} },
      })}`;
      const signature = await crypto.subtle.sign('Ed25519', privateKey, Buffer.from(input));
      return receiver.verifySet(`${input}.${Buffer.from(signature).toString('base64url')}`);
    },
  ],
];

describe.each(PATHS)('§12.4 rule 1: %s', (_name, verify) => {
  it.each([
    ['ES256', 'ES256'],
    ['""', ''],
    ['null', null],
    ['a number', 5],
    ['another spelling', 'eddsa'],
  ])('an Ed25519 key with alg %s verifies nothing', async (_l, alg) => {
    await expect(verify([withAlg(alg)])).rejects.toThrow();
  });

  it('the same key with no alg member verifies', async () => {
    await expect(verify([withAlg(undefined)])).resolves.toBeDefined();
  });

  it('an ML-DSA-65 entry and a key with alg null beside it do not stop the set from loading', async () => {
    await expect(verify([AKP, { ...withAlg(null), kid: 'other' }, key.jwk])).resolves.toBeDefined();
  });
});

describe('§12.4 rule 1 b', () => {
  it('a header naming ML-DSA-65 is refused with no JWKS fetch', async () => {
    let fetches = 0;
    server.use(
      http.get(`${BASE}${JWKS_PATH}`, () => {
        fetches += 1;
        return HttpResponse.json({ keys: [AKP, key.jwk] });
      }),
    );
    const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const token = `${b64({ alg: 'ML-DSA-65', kid: 'pq' })}.${b64({ sub: 'u' })}.AAAA`;
    await expect(
      createVerifier(BASE).verifyAccessToken(token, { expectedTenantId: 't', acceptAnyTenantAudience: true }),
    ).rejects.toThrow();
    expect(fetches).toBe(0);
  });
});
