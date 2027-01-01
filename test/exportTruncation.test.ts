// An export cut on the way must fail, not arrive short: a compressed body that ends early, with
// no framing to show it, was returned as the whole export.

import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';

import { AxiamClient } from '../src/rest/client.js';

let close: (() => void) | undefined;
afterEach(() => close?.());

/** A server that answers every request with `body` as gzip and then closes the connection. */
async function serve(body: Buffer): Promise<AxiamClient> {
  const server = createServer((_req, res) => {
    res.useChunkedEncodingByDefault = false;
    res.writeHead(200, { 'content-encoding': 'gzip', connection: 'close' });
    res.end(body);
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  close = () => server.close();
  const client = new AxiamClient({
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    tenantId: '11111111-1111-1111-1111-111111111111',
    retryEnabled: false,
  });
  client.session.authenticated = true;
  return client;
}

const TEXT = Array.from({ length: 500 }, (_, i) => `{"line":${i}}`).join('\n');

describe('a compressed export', () => {
  it('is returned whole', async () => {
    const client = await serve(gzipSync(TEXT));
    const bytes = await client.privacy.downloadExport('token');
    expect(new TextDecoder().decode(bytes)).toBe(TEXT);
  });

  it('is an error when it is cut', async () => {
    const whole = gzipSync(TEXT);
    const client = await serve(whole.subarray(0, whole.length - 40));
    await expect(client.privacy.downloadExport('token')).rejects.toThrow();
  });
});
