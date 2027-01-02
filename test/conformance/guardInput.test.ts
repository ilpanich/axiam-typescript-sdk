// `guard_input` — CONTRACT.md §11.2 rule 16: input a library refuses ends in the documented error.
// Node hands header bytes to the application as latin1, which is how they are given here.

import { Buffer } from 'node:buffer';
import type { Request, Response } from 'express';
import { describe, expect, it, vi } from 'vitest';

import { fromParam } from '../../src/middleware/authzCore.js';
import { requireAccess, requireAuth, type AxiamRequest } from '../../src/middleware/express.js';
import { createVerifier } from '../../src/node/jwks.js';
import { managementClient } from '../managementSupport.js';
import { group, type Vector } from './vectors.js';

const TENANT = '11111111-1111-1111-1111-111111111111';

describe('conformance: guard_input', () => {
  it.each(group('guard_input').cases as Vector[])('$name', async (vector) => {
    const value = Buffer.from(vector.value_b64, 'base64').toString('latin1');
    const session = {
      jwksVerifier: createVerifier('https://127.0.0.1:9'),
      tenantId: TENANT,
      tenantHeaderValue: TENANT,
      expectedAudience: 'axiam:user',
      authzClient: managementClient(),
    };
    let status: number | undefined;
    let body: { error?: string } | undefined;
    const res = {
      status: (s: number) => ((status = s), res),
      json: (b: { error?: string }) => ((body = b), res),
      setHeader: () => res,
    };
    const next = vi.fn();
    const request = {
      method: 'GET',
      url: '/',
      headers:
        vector.where === 'bearer_token'
          ? { authorization: `Bearer ${value}` }
          : vector.where === 'session_cookie'
            ? { cookie: `axiam_access=${value}` }
            : {},
      params: { id: value },
      socket: {},
      ...(vector.where === 'resource_id' ? { axiamUser: { userId: TENANT, tenantId: TENANT, roles: [] } } : {}),
    } as unknown as AxiamRequest as Request;
    const guard =
      vector.where === 'resource_id' ? requireAccess(session, 'read', fromParam('id')) : requireAuth(session);

    await guard(request, res as unknown as Response, next);

    expect(next).not.toHaveBeenCalled();
    expect(status).toBe(vector.status);
    expect(body?.error).toBe(vector.error);
  });
});
