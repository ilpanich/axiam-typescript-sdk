// `management_ids` — CONTRACT.md §27.4 rule 2: an id that is not a UUID is refused, with no request.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { BASE_URL, managementClient, mockServer } from '../managementSupport.js';
import { expectation, group, type Vector } from './vectors.js';

const OK = '11111111-1111-4111-8111-111111111111';

describe('conformance: management_ids', () => {
  it.each(group('management_ids').cases as Vector[])('$value', async (vector) => {
    let requests = 0;
    mockServer().use(
      http.all(`${BASE_URL}/*`, () => {
        requests += 1;
        return HttpResponse.json({});
      }),
    );
    const client = managementClient();
    // One id of its own, and one in the second place of a path.
    const calls = [
      () => client.users.get(vector.value),
      () => client.roles.revokePermission(OK, vector.value),
    ];
    for (const call of calls) {
      if (expectation(vector.expect, ['accept', 'refuse']) === 'accept') {
        await call();
      } else {
        await expect(call()).rejects.toThrow('UUID');
      }
    }
    expect(requests).toBe(vector.expect === 'accept' ? calls.length : 0);
  });

  it('still takes the three text values as text (required test)', async () => {
    const paths: string[] = [];
    mockServer().use(
      http.all(`${BASE_URL}/*`, ({ request }) => {
        paths.push(new URL(request.url).pathname);
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const client = managementClient();
    await client.users.deleteMfaMethod(OK, 'totp');
    await client.privacy.withdrawScopeConsent('https://app.example/client');
    expect(paths[0]).toContain('/totp');
    expect(paths[1]).toContain('https%3A%2F%2Fapp.example%2Fclient');
  });
});
