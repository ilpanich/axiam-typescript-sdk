// CONTRACT.md §28.5 rule 3: a guard with `resourceMetadataUrl` admits one audience, the
// document's `resource`. A second one would be admitted without ever being announced.

import { describe, expect, it } from 'vitest';
import { ValidationError } from '../../src/management/errors.js';
import { mcpGuardChallenges } from '../../src/middleware/mcpCore.js';

const RESOURCE = 'https://mcp.example.com';
const resourceMetadataUrl = `${RESOURCE}/.well-known/oauth-protected-resource`;

describe('a metadata URL with several audiences refuses to start', () => {
  it.each([
    [[RESOURCE, 'axiam:user']],
    [['axiam:user', RESOURCE]],
  ])('%j', (expectedAudience) => {
    expect(() => mcpGuardChallenges({ resourceMetadataUrl, expectedAudience }, 'requireAuth')).toThrow(ValidationError);
  });

  it('one audience, once or twice, is accepted', () => {
    for (const expectedAudience of [RESOURCE, [RESOURCE], [RESOURCE, RESOURCE]]) {
      expect(mcpGuardChallenges({ resourceMetadataUrl, expectedAudience }, 'requireAuth')).toBeDefined();
    }
  });
});
