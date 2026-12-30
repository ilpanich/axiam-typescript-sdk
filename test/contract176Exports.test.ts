// CONTRACT.md §27.8 "Raw bodies" (contract 1.76): the two exports return their content; and §8b:
// no error repeats a broker URL.

import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { inspect } from 'node:util';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { assertAmqpsUrl } from '../src/amqp/transport.js';
import { NetworkError } from '../src/core/errors.js';
import { NotFoundError } from '../src/management/errors.js';
import { AxiamClient } from '../src/rest/client.js';
import {
  BASE_URL,
  EXAMPLE_ID,
  managementClient,
  mockServer,
  ORG_ID,
  retryingManagementClient,
  TENANT_ID,
} from './managementSupport.js';

const server = mockServer();
const EXPORT = '{"name":"Zoë"}\n{"name":"é"}\n';
const calls: Array<[string, 'get' | 'post', string, (c: AxiamClient) => Promise<Uint8Array>]> = [
  ['privacy.downloadExport', 'get', '/api/v1/account/export/tok', (c) => c.privacy.downloadExport('tok')],
  [
    'tenants.exportAudit',
    'post',
    `/api/v1/organizations/${ORG_ID}/tenants/${EXAMPLE_ID}/audit-export`,
    (c) => c.tenants.exportAudit(EXAMPLE_ID),
  ],
];

describe.each(calls)('§27.8 raw body: %s', (_name, method, path, call) => {
  function answer(status: number, body: string): void {
    server.use(
      http[method](`${BASE_URL}${path}`, () => new HttpResponse(body, { status, headers: { 'content-type': 'application/json' } })),
    );
  }

  it('returns the body byte for byte, unparsed', async () => {
    answer(200, EXPORT);
    const got = await call(managementClient());
    expect(got).toBeInstanceOf(Uint8Array);
    expect([...got]).toEqual([...Buffer.from(EXPORT, 'utf8')]);
  });

  it('returns an empty value for an empty body', async () => {
    answer(200, '');
    expect(await call(managementClient())).toHaveLength(0);
  });

  it('maps a 404 as usual', async () => {
    answer(404, JSON.stringify({ error: 'not_found', message: 'no such export' }));
    const error = await call(managementClient()).then(() => undefined, (e: unknown) => e);
    expect(error).toBeInstanceOf(NotFoundError);
    expect((error as Error).message).toContain('no such export');
  });
});

/** A real socket: a body shorter than its Content-Length, then the connection closes. */
async function breakingOff(
  marker: string,
  run: (baseUrl: string) => Promise<void>,
): Promise<number> {
  let requests = 0;
  const truncating = createServer((_req, res) => {
    requests += 1;
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': '4096' });
    res.write(marker, () => res.destroy());
  });
  await new Promise<void>((done) => truncating.listen(0, '127.0.0.1', done));
  const { port } = truncating.address() as AddressInfo;
  server.use(http.all(`http://127.0.0.1:${port}/*`, () => undefined));
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    truncating.close();
  }
  return requests;
}

describe('§27.8 download_export is never retried', () => {
  it('a broken transfer is one request and a NetworkError without the part that arrived', async () => {
    const marker = `m${randomBytes(8).toString('hex')}`;
    const requests = await breakingOff(marker, async (baseUrl) => {
      const client = new AxiamClient({ baseUrl, tenantId: TENANT_ID, orgId: ORG_ID, allowInsecure: true } as ConstructorParameters<typeof AxiamClient>[0]);
      client.session.authenticated = true;
      const error = await client.privacy.downloadExport('tok').then(() => undefined, (e: unknown) => e);
      expect(error).toBeInstanceOf(NetworkError);
      expect(inspect(error, { depth: 10 })).not.toContain(marker);
    });
    expect(requests).toBe(1);
  });

  it('a 503 is one request', async () => {
    let requests = 0;
    server.use(
      http.get(`${BASE_URL}/api/v1/account/export/tok`, () => {
        requests += 1;
        return HttpResponse.json({ error: 'service_unavailable' }, { status: 503 });
      }),
    );
    await expect(retryingManagementClient().privacy.downloadExport('tok')).rejects.toBeInstanceOf(NetworkError);
    expect(requests).toBe(1);
  });
});

it('§8b: a refused broker URL is named by its scheme at most', () => {
  const password = randomBytes(12).toString('hex');
  let thrown: unknown;
  try {
    assertAmqpsUrl(`amqp://axiam:${password}@broker.example.test:5672/`);
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(NetworkError);
  const text = inspect(thrown, { depth: 10 });
  expect(text).not.toContain(password);
  expect(text).not.toContain('broker.example.test');
  expect(text).toContain('amqps://');
});
