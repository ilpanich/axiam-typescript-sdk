// CONTRACT.md §27.4 rule 1: `platform.health`, `platform.ready` and `privacy.cancelDelete` need
// no session.

import { randomBytes } from 'node:crypto';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { AuthError, NetworkError } from '../src/core/errors.js';
import { AxiamClient } from '../src/rest/client.js';
import { ORG_ID, TENANT_ID } from './managementSupport.js';

const running: Server[] = [];
afterEach(() => {
  for (const server of running.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

async function against(status: number): Promise<{ client: AxiamClient; seen: IncomingHttpHeaders[] }> {
  const seen: IncomingHttpHeaders[] = [];
  const server = createServer((req, res) => {
    seen.push(req.headers);
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end('{"status":"ok","database":"ok","profile":"full"}');
  });
  running.push(server);
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const client = new AxiamClient({
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    tenantId: TENANT_ID,
    orgId: ORG_ID,
    allowInsecure: true,
    retry: { enabled: false },
  } as ConstructorParameters<typeof AxiamClient>[0]);
  return { client, seen };
}

const calls: [string, (client: AxiamClient) => Promise<unknown>][] = [
  ['platform.health', (c) => c.platform.health()],
  ['platform.ready', (c) => c.platform.ready()],
  ['privacy.cancelDelete', (c) => c.privacy.cancelDelete(randomBytes(16).toString('hex'))],
];

describe.each(calls)('%s without a session', (_name, call) => {
  it('is one request with no credential', async () => {
    const { client, seen } = await against(200);
    await call(client);
    expect(seen).toHaveLength(1);
    expect(seen[0]!.authorization).toBeUndefined();
    expect(seen[0]!.cookie).toBeUndefined();
  });

  it('works after a logout too', async () => {
    const { client, seen } = await against(200);
    client.session.signedOut = true;
    await call(client);
    expect(seen).toHaveLength(1);
  });

  it('starts no refresh on a 401', async () => {
    const { client, seen } = await against(401);
    await expect(call(client)).rejects.toBeInstanceOf(AuthError);
    expect(seen).toHaveLength(1);
  });

  it('is refused by a closed client', async () => {
    const { client, seen } = await against(200);
    client.close();
    await expect(call(client)).rejects.toBeInstanceOf(NetworkError);
    expect(seen).toHaveLength(0);
  });
});

it('another operation is still refused without a wire call', async () => {
  const { client, seen } = await against(200);
  await expect(client.users.list()).rejects.toBeInstanceOf(AuthError);
  expect(seen).toHaveLength(0);
});
