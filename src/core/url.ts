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

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether the whole value is a UUID in the hyphenated form. */
export function isUuid(value: unknown): value is string {
  return typeof value === 'string' && value.length === 36 && UUID.test(value);
}

/**
 * A path segment that is a UUID (CONTRACT.md §27.4 rule 2): the whole value in the hyphenated
 * form, neither trimmed nor repaired.
 *
 * @internal
 */
export function uuidSegment(value: string, parameter: string, operation: string): string {
  if (!isUuid(value)) {
    throw new NetworkError(`${operation}: ${parameter} must be a UUID`);
  }
  return value;
}

/** Whether `hostname` (as `URL` gives it) is loopback: `localhost`, `127.0.0.0/8` or `[::1]`. */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === 'localhost' || host === '[::1]' || host === '::1' || /^127(\.\d{1,3}){3}$/.test(host);
}

/**
 * CONTRACT.md §6 (contract 1.77): every address a request goes to is `https`, or `http` on a
 * loopback host. There is no opt-out.
 *
 * @param name the option or discovery member the address came from, named in the refusal.
 * @param also a further TLS scheme the caller's transport speaks (`grpcs`), with its plaintext
 *   twin (`grpc`) under the same loopback rule.
 * @throws NetworkError for any other address, one that does not parse or has no host included.
 */
export function assertSecureUrl(name: string, raw: string, also?: 'grpc'): URL {
  let url: URL | undefined;
  // `URL` reads `https:///base` as the host `base`, so an empty authority is refused first.
  if (typeof raw === 'string' && /^[a-z]+:\/\/(?![/\\])/i.test(raw)) {
    try {
      url = new URL(raw);
    } catch {
      url = undefined;
    }
  }
  if (url && url.hostname !== '') {
    const tls = url.protocol === 'https:' || (also !== undefined && url.protocol === `${also}s:`);
    const plain = url.protocol === 'http:' || (also !== undefined && url.protocol === `${also}:`);
    if (tls || (plain && isLoopbackHost(url.hostname))) return url;
  }
  throw new NetworkError(
    `${name} must be an https URL (http only on a loopback host: localhost, 127.0.0.0/8, [::1]) (CONTRACT.md §6)`,
  );
}
