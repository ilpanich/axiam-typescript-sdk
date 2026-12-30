import { NetworkError } from './errors.js';

/**
 * Whether a `GET` or `HEAD` redirect from `from` to `to` may be followed (CONTRACT.md §12.1
 * rule 3): within one origin, or from `http` on port 80 to `https` on port 443 of the same host.
 *
 * @internal
 */
export function mayFollow(from: URL, to: URL): boolean {
  return to.origin === from.origin || isUpgrade(from, to);
}

/** `URL.port` is empty for a scheme's own port. */
function isUpgrade(from: URL, to: URL): boolean {
  return (
    from.protocol === 'http:' &&
    to.protocol === 'https:' &&
    from.port === '' &&
    to.port === '' &&
    to.hostname === from.hostname
  );
}

/**
 * axios's `beforeRedirect` for a read (Node): refuses a hop {@link mayFollow} does not allow,
 * without naming the `Location`.
 *
 * @internal
 */
export function refuseForeignRedirect(
  options: Record<string, unknown>,
  _response: unknown,
  request?: { url: string; headers: Record<string, unknown> },
): void {
  const from = request === undefined ? undefined : new URL(request.url);
  const to = new URL(String(options.href));
  if (from === undefined || !mayFollow(from, to)) {
    throw new NetworkError('the server answered with a redirect to another origin, which is not followed');
  }
  // axios drops `Authorization` on every change of origin, the upgrade included.
  if (isUpgrade(from, to)) {
    const headers = options.headers as Record<string, unknown>;
    for (const [name, value] of Object.entries(request!.headers)) {
      if (name.toLowerCase() === 'authorization') headers[name] = value;
    }
  }
}
