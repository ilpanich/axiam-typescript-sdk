import { NetworkError } from './errors.js';

/**
 * `value` without the slashes at its end. A loop and not `/\/+$/`, which takes quadratic time on
 * many slashes that something else follows.
 *
 * @internal
 */
export function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}

/**
 * One string as exactly one path segment: percent-encoded, and refused before
 * anything is sent when it is empty, `.` or `..`, which URL handling would
 * resolve to another route (CONTRACT.md §27.18).
 *
 * @internal
 */
export function pathSegment(value: string, parameter: string, operation: string): string {
  if (value === '' || value === '.' || value === '..') {
    throw new NetworkError(`${operation}: ${parameter} must not be empty, "." or ".."`);
  }
  return encodeURIComponent(value);
}

/** Whether `hostname` (as `URL` gives it) is loopback: `localhost`, `127.0.0.0/8` or `[::1]`. */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === 'localhost' || host === '[::1]' || host === '::1' || /^127(\.\d{1,3}){3}$/.test(host);
}
