// `mailed_links` — CONTRACT.md §25.4 rule 4: the token of a mailed link, fragment first.

import { describe, expect, it } from 'vitest';

import { parseMailedLink } from '../../src/rest/index.js';
import { group, type Vector } from './vectors.js';

describe('conformance: mailed_links', () => {
  it.each(group('mailed_links').cases as Vector[])('$name', (vector) => {
    const link = parseMailedLink(vector.url);
    expect(link.tenantId).toBe(vector.tenant_id);
    expect(link.token.expose()).toBe(vector.token);
  });
});
