// `introspection` — CONTRACT.md §12.1: `cnf`, `aud` and `permissions` reach the caller.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { createOidcClient, type OidcConfiguration } from '../../src/node/index.js';
import { AxiamClient } from '../../src/rest/client.js';
import { mockServer } from '../managementSupport.js';
import { group, type Vector } from './vectors.js';

const BASE = 'https://introspect.test';
const tenantId = '11111111-1111-1111-1111-111111111111';

describe('conformance: introspection', () => {
  it.each(group('introspection').cases as Vector[])('$name', async (vector) => {
    mockServer().use(http.post(`${BASE}/oauth2/introspect`, () => HttpResponse.json(vector.body)));
    const client = new AxiamClient({ baseUrl: BASE, tenantId });
    const result = await createOidcClient(client.session, { clientId: 'c', clientSecret: 's' }).introspect({
      token: 't',
      tenantId,
      configuration: { issuer: BASE, introspection_endpoint: `${BASE}/oauth2/introspect` } as OidcConfiguration,
    });
    const got = result as unknown as Record<string, unknown>;
    for (const name of vector.absent) expect(got).not.toHaveProperty(name);
    for (const [name, value] of Object.entries<Vector>(vector.present)) {
      expect(got[name]).toEqual(
        name === 'permissions'
          ? value.map((p: Vector) => ({ resourceId: p.resource_id, resourceScopes: p.resource_scopes, exp: p.exp }))
          : value,
      );
    }
  });
});
