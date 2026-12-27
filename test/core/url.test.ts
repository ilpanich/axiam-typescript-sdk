import { describe, expect, it } from 'vitest';
import { trimTrailingSlashes } from '../../src/core/url.js';
import { createNodeSession } from '../../src/node/session.js';
import { isOAuth2Endpoint } from '../../src/rest/interceptors.js';

const MANY = '/'.repeat(100_000);

/** Milliseconds `run` takes. The regular expression this replaced takes seconds here. */
function elapsed(run: () => void): number {
  const start = performance.now();
  run();
  return performance.now() - start;
}

describe('trimTrailingSlashes', () => {
  it.each([
    ['', ''],
    ['/', ''],
    ['///', ''],
    ['https://iam.example.com', 'https://iam.example.com'],
    ['https://iam.example.com/', 'https://iam.example.com'],
    ['https://iam.example.com/a//b///', 'https://iam.example.com/a//b'],
    ['/a/ ', '/a/ '],
    ['/a/\n', '/a/\n'],
  ])('%j gives %j, as the regular expression did', (value, trimmed) => {
    expect(trimTrailingSlashes(value)).toBe(trimmed);
    expect(value.replace(/\/+$/, '')).toBe(trimmed);
  });

  it('is quick on many slashes, at the end or before another character', () => {
    expect(elapsed(() => {
      expect(trimTrailingSlashes(`${MANY}x`) === `${MANY}x`).toBe(true);
      expect(trimTrailingSlashes(`x${MANY}`)).toBe('x');
    })).toBeLessThan(500);
  });

  it('is what the base URL of a session goes through', () => {
    const baseUrl = `https://iam.example.com${MANY}x`;
    expect(elapsed(() => isOAuth2Endpoint('/oauth2/token', baseUrl))).toBeLessThan(500);
    const session = createNodeSession({ baseUrl, tenantSlug: 'acme' });
    expect(elapsed(() => session.detach(undefined))).toBeLessThan(500);
  });
});
