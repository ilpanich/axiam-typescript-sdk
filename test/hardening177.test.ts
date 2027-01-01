// Small hardening of the security round: the deadline of a gRPC call, and which path of an MCP
// resource-metadata URL is served without a token.

import * as grpc from '@grpc/grpc-js';
import { describe, expect, it } from 'vitest';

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
