// CONTRACT.md §10.4 rule 2 (contract 1.77): the feed is fetched in the background, in one flight,
// with its own timeout; the held set ages out after the document's `ttl`; repeated failure is
// reported; the client's CA and the `https` rule apply.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { RevocationFeed } from '../../src/node/revocationFeed.js';

const BASE = 'https://feed.test';
const document = (sids: string[], ttl = 900): Response =>
  new Response(
    JSON.stringify({ alg: 'SHA-256', ttl, revoked: sids.map((s) => RevocationFeed.entryFor(s)) }),
  );

/** A fetch whose answers the test releases one by one. */
function gated() {
  const pending: Array<(r: Response) => void> = [];
  const fetchImpl = vi.fn(
    () => new Promise<Response>((resolve) => void pending.push(resolve)),
  ) as unknown as typeof fetch & ReturnType<typeof vi.fn>;
  return { fetchImpl, pending };
}

const twenty = (feed: RevocationFeed, sid: string): Promise<boolean[]> =>
  Promise.all(Array.from({ length: 20 }, () => feed.isRevoked(sid)));

afterEach(() => vi.useRealTimers());

describe('§10.4 rule 2: one flight in the background', () => {
  it('shares the first fetch among the guards that arrive before it ends', async () => {
    const { fetchImpl, pending } = gated();
    const answers = twenty(new RevocationFeed(BASE, { fetchImpl }), 's');
    await Promise.resolve();
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    pending[0]!(document(['s']));
    expect(await answers).toEqual(Array(20).fill(true));
  });

  it('answers a stale set at once and starts one fetch', async () => {
    let now = 0;
    const { fetchImpl, pending } = gated();
    const feed = new RevocationFeed(BASE, { fetchImpl, now: () => now });
    const first = feed.isRevoked('s');
    pending[0]!(document(['s']));
    await first;

    now = 30_000;
    // The second fetch is never released while these are answered.
    expect(await twenty(feed, 's')).toEqual(Array(20).fill(true));
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    pending[1]!(document([]));
    await vi.waitFor(async () => expect(await feed.isRevoked('s')).toBe(false));
  });

  it('holds no guard longer than the timeout when the feed sends nothing', async () => {
    vi.useFakeTimers();
    const { fetchImpl } = gated();
    const answer = new RevocationFeed(BASE, { fetchImpl }).isRevoked('s');
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await answer).toBe(false);
  });

  it('drops the held set after ttl, counted from the last good fetch', async () => {
    let now = 0;
    let up = true;
    const fetchImpl = (async () => {
      if (!up) throw new Error('down');
      return document(['s'], 60);
    }) as typeof fetch;
    const feed = new RevocationFeed(BASE, { fetchImpl, now: () => now, logger: { warn: () => {} } });
    expect(await feed.isRevoked('s')).toBe(true);
    up = false;
    now = 59_999;
    expect(await feed.isRevoked('s')).toBe(true);
    now = 60_000;
    expect(await feed.isRevoked('s')).toBe(false);
  });

  it('reports three failures in a row once, and the next success', async () => {
    const warnings: string[] = [];
    let up = false;
    const fetchImpl = (async () => (up ? document([]) : new Response('', { status: 503 }))) as typeof fetch;
    const feed = new RevocationFeed(BASE, {
      fetchImpl,
      logger: { warn: (_event, message) => void warnings.push(message) },
    });
    for (let i = 0; i < 2; i += 1) await feed.refresh();
    expect(warnings).toEqual([]);
    for (let i = 0; i < 3; i += 1) await feed.refresh();
    expect(warnings).toEqual([expect.stringContaining('HTTP 503')]);
    up = true;
    await feed.refresh();
    await feed.refresh();
    expect(warnings).toHaveLength(2);
  });

  it('refuses a feed that is not https, loopback excepted', () => {
    expect(() => new RevocationFeed('http://feed.test')).toThrow('https');
    expect(() => new RevocationFeed('not a url')).toThrow('https');
    for (const ok of ['http://localhost:8080', 'http://127.8.0.1', 'http://[::1]:1']) {
      expect(() => new RevocationFeed(ok)).not.toThrow();
    }
  });
});

describe('§10.4 rule 2: the caller\'s CA', () => {
  it('loads a feed behind a private CA given as customCa', { timeout: 30_000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'axiam-feed-ca-'));
    const openssl = (...args: string[]) => void execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
    const read = (f: string) => readFileSync(join(dir, f), 'utf8');
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2', '-subj', '/CN=Feed CA');
    openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1');
    openssl('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.crt', '-days', '2', '-copy_extensions', 'copyall');
    const server = createServer({ key: read('srv.key'), cert: read('srv.crt') }, (_req, res) => {
      res.end(JSON.stringify({ alg: 'SHA-256', ttl: 900, revoked: [RevocationFeed.entryFor('s')] }));
    });
    server.on('tlsClientError', () => undefined);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const logger = { warn: () => undefined };
      expect(await new RevocationFeed(url, { logger }).isRevoked('s')).toBe(false);
      expect(await new RevocationFeed(url, { logger, customCa: read('ca.crt') }).isRevoked('s')).toBe(true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
