// `revocation_feed` — CONTRACT.md §10.4 rule 3: which documents replace the held set.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { RevocationFeed } from '../../src/node/revocationFeed.js';
import { mockServer } from '../managementSupport.js';
import { expectation, group, type Vector } from './vectors.js';

const { held_sid, cases } = group('revocation_feed');
const BASE = 'https://feed.test';

describe('conformance: revocation_feed', () => {
  it.each(cases as Vector[])('$name', async (vector) => {
    let answer = () =>
      HttpResponse.json({ alg: 'SHA-256', ttl: 900, revoked: [RevocationFeed.entryFor(held_sid)] });
    mockServer().use(http.get(`${BASE}/oauth2/revocations`, () => answer()));
    const feed = new RevocationFeed(BASE, { logger: { warn: () => undefined } });
    await feed.refresh();
    expect(await feed.isRevoked(held_sid)).toBe(true);

    answer = () => new HttpResponse(vector.body, { status: vector.status }) as never;
    await feed.refresh();
    const set = expectation(vector.set, ['replaced', 'kept']);
    expect(await feed.isRevoked(held_sid)).toBe(set === 'kept' || vector.revoked.includes(held_sid));
    for (const sid of vector.revoked) expect(await feed.isRevoked(sid), sid).toBe(true);
    for (const sid of vector.admitted) expect(await feed.isRevoked(sid), sid).toBe(false);
  });
});
