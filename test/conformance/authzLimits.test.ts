// `authz_limits` — CONTRACT.md §11.2 rule 15. This SDK refuses a long batch; it does not split it.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { ValidationError } from '../../src/management/errors.js';
import { BASE_URL, managementClient, mockServer } from '../managementSupport.js';
import { expectation, group, type Vector } from './vectors.js';

const ID = '11111111-1111-4111-8111-111111111111';
const vectors = group('authz_limits');

/** Serve both check routes and count the requests. */
function serve(): { count: number } {
  const requests = { count: 0 };
  mockServer().use(
    http.post(`${BASE_URL}/api/v1/authz/check`, () => {
      requests.count += 1;
      return HttpResponse.json({ allowed: true });
    }),
    http.post(`${BASE_URL}/api/v1/authz/check/batch`, async ({ request }) => {
      requests.count += 1;
      const { checks } = (await request.json()) as { checks: unknown[] };
      return HttpResponse.json({ results: checks.map(() => ({ allowed: true })) });
    }),
  );
  return requests;
}

describe('conformance: authz_limits', () => {
  it.each(vectors.cases as Vector[])('name $name', async (vector) => {
    const requests = serve();
    const client = managementClient();
    const calls = [
      () => client.checkAccess({ action: vector.value, resourceId: ID }),
      () => client.checkAccess({ action: 'read', resourceId: ID, scope: vector.value }),
      () => client.batchCheck([{ action: vector.value, resourceId: ID }]),
    ];
    const accept = expectation(vector.expect, ['accept', 'refuse']) === 'accept';
    for (const call of calls) {
      if (accept) await call();
      else await expect(call()).rejects.toBeInstanceOf(ValidationError);
    }
    expect(requests.count).toBe(accept ? calls.length : 0);
  });

  it.each(vectors.batches as Vector[])('a batch of $items', async (batch) => {
    const requests = serve();
    const checks = Array.from({ length: batch.items }, () => ({ action: 'read', resourceId: ID }));
    const call = managementClient().batchCheck(checks);
    if (expectation(batch.without_split, ['accept', 'refuse']) === 'accept') {
      await expect(call).resolves.toHaveLength(batch.items);
      expect(requests.count).toBe(1);
    } else {
      await expect(call).rejects.toBeInstanceOf(ValidationError);
      expect(requests.count).toBe(0);
    }
  });
});
