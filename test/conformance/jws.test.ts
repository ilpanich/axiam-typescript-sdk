// `jws` — CONTRACT.md §12.4 rules 1 and 2, §10.1 rule 1, §12.7.3 rule 1 and §32.7 steps 3 to 5:
// `EdDSA` and `ES384`, the key deciding the algorithm.

import { http, HttpResponse } from 'msw';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { AxiamClient } from '../../src/rest/client.js';
import { createVerifier } from '../../src/node/jwks.js';
import { createOidcClient, type OidcConfiguration } from '../../src/node/index.js';
import { SsfReceiver } from '../../src/node/ssf.js';
import { mockServer } from '../managementSupport.js';
import { expectation, group, type Vector } from './vectors.js';

const { now, issuer, tenant_id, audience, nonce, cases } = group('jws');

beforeAll(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(now * 1000);
});
afterAll(() => vi.useRealTimers());

const client = () => new AxiamClient({ baseUrl: issuer, tenantId: tenant_id });

const verify: Record<string, (token: string) => Promise<unknown>> = {
  access_token: (token) =>
    createVerifier(issuer).verifyAccessToken(token, {
      expectedTenantId: tenant_id,
      expectedIssuer: issuer,
      expectedAudience: audience.access_token,
    }),
  id_token: (token) =>
    createVerifier(issuer).verifyIdToken(token, { issuer, clientId: audience.id_token, nonce }),
  logout_token: (token) =>
    createOidcClient(client().session, { clientId: audience.logout_token }).verifyLogoutToken(token, {
      issuer,
      jwks_uri: `${issuer}/oauth2/jwks`,
    } as OidcConfiguration),
  set: (token) =>
    new SsfReceiver(client(), {
      issuer,
      audience: audience.set,
      jwksUri: `${issuer}/oauth2/jwks`,
    }).verifySet(token),
};

describe('conformance: jws', () => {
  it.each(cases as Vector[])('$name', async (vector) => {
    let fetches = 0;
    mockServer().use(
      http.get(`${issuer}/oauth2/jwks`, () => {
        fetches += 1;
        return HttpResponse.json(vector.jwks);
      }),
    );
    expect(verify).toHaveProperty(vector.kind);
    const result = verify[vector.kind]!(vector.token);
    if (expectation(vector.expect, ['accept', 'refuse']) === 'accept') {
      await expect(result).resolves.toBeDefined();
    } else {
      await expect(result).rejects.toThrow();
      if (vector.why?.includes('no JWKS fetch')) expect(fetches).toBe(0);
    }
  });
});
