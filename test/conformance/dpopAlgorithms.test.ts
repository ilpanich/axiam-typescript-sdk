// `dpop_algorithms` — CONTRACT.md §21.7.2 checks 2, 3 and 8.

import { describe, expect, it } from 'vitest';

import { InMemoryJtiStore, verifyDpopProof } from '../../src/node/dpop.js';
import { expectation, group, type Vector } from './vectors.js';

const { now, method, url, access_token, cases } = group('dpop_algorithms');

describe('conformance: dpop_algorithms', () => {
  it.each(cases as Vector[])('$name', async (vector) => {
    const result = verifyDpopProof(vector.proof, {
      httpMethod: method,
      httpUri: url,
      accessToken: access_token,
      jtiStore: new InMemoryJtiStore(),
      expectedJkt: vector.jkt,
      nowMs: now * 1000,
    });
    if (expectation(vector.expect, ['accept', 'refuse']) === 'accept') {
      await expect(result).resolves.toBe(vector.jkt);
    } else {
      await expect(result).rejects.toThrow();
    }
  });
});
