// CONTRACT.md §6.2 (contract 1.70) — the three required handshake tests, per
// transport (REST, gRPC, AMQP), against local TLS 1.3 servers this file starts
// (see ./pqServer.ts), trusting their certificate through `customCa` (§6) —
// never a public endpoint, never with verification relaxed.
//
// 1. Hybrid-only server: asserted according to the capability query. Where it
//    says `true` the handshake succeeds (REST also reads the negotiated group
//    as X25519MLKEM768, or "unknown" where Node does not name it); where it says
//    `false` the handshake fails. So the file is correct in a runtime with
//    OpenSSL >= 3.5 and in one without.
// 2. X25519-only server: the handshake succeeds everywhere.
// 3. No global state: Node's process-wide TLS defaults and `https.globalAgent`
//    are the same after the SDK built its clients and completed handshake 1.

import { Sensitive } from '../../src/core/index.js';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { CookieJar } from 'tough-cookie';
import amqp from 'amqplib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AxiamClient } from '../../src/rest/client.js';
import { createNodeClient, NodeSession } from '../../src/node/session.js';
import { createSession } from '../../src/rest/session.js';
import { TokenManager } from '../../src/node/tokenManager.js';
import { createVerifier } from '../../src/node/jwks.js';
import { AuthzGrpcClient } from '../../src/grpc/client.js';
import { buildAmqpConnectOptions } from '../../src/amqp/transport.js';
import { postQuantumKexAvailable } from '../../src/rest/pqKex.js';
import { eventually, generatePki, NODE_GROUP, nodeCanServe, startPqServer, type Pki, type PqServer, type ServerGroup } from './pqServer.js';

function snapshotGlobalTls(): Record<string, unknown> {
  return {
    DEFAULT_ECDH_CURVE: tls.DEFAULT_ECDH_CURVE,
    DEFAULT_MIN_VERSION: tls.DEFAULT_MIN_VERSION,
    DEFAULT_MAX_VERSION: tls.DEFAULT_MAX_VERSION,
    DEFAULT_CIPHERS: tls.DEFAULT_CIPHERS,
    globalAgent: https.globalAgent,
    globalAgentOptions: JSON.stringify(https.globalAgent.options),
    OPENSSL_CONF: process.env.OPENSSL_CONF,
  };
}

const before = snapshotGlobalTls();
const available = postQuantumKexAvailable();

let pki: Pki;
const servers: Partial<Record<ServerGroup, PqServer>> = {};

beforeAll(async () => {
  pki = generatePki();
  servers.hybrid = await startPqServer('hybrid', pki);
  servers.x25519 = await startPqServer('x25519', pki);
}, 120_000);

afterAll(async () => {
  for (const server of Object.values(servers)) await server?.close();
  pki?.cleanup();
});

/** The server for `group`, or a skip with the reason when none can be started here. */
function serverOr(group: ServerGroup, skip: (note: string) => void): PqServer {
  const server = servers[group];
  if (server === undefined) {
    skip(
      `no ${group}-only TLS 1.3 server can be started here: this Node's OpenSSL cannot serve it ` +
        'and Go >= 1.24 is not on PATH (the SDK side was not exercised)',
    );
  }
  return server as PqServer;
}

function grpcSession(baseUrl: string): NodeSession {
  const jar = new CookieJar();
  const base = createSession({ baseUrl, tenantSlug: 'acme' });
  const node = new NodeSession(
    { baseUrl, tenantSlug: 'acme' },
    base,
    new TokenManager(jar, baseUrl, base.tenantHeaderValue),
    createVerifier(baseUrl),
    jar,
  );
  // A gRPC call without an access token is refused before it is sent.
  node.deviceAccessToken = new Sensitive('test-token');
  return node;
}

/** One REST GET through a Node-persona client; true when the request reached the server. */
async function restRoundTrip(server: PqServer): Promise<{ ok: boolean; group: string | undefined }> {
  const client = createNodeClient({ baseUrl: `https://127.0.0.1:${server.port}`, tenantSlug: 'acme', customCa: pki.caCert });
  try {
    const res = await client.session.axios.get('/api/v1/health', { timeout: 10_000 });
    return { ok: res.status === 200, group: client.negotiatedKeyExchangeGroup() };
  } catch {
    return { ok: false, group: client.negotiatedKeyExchangeGroup() };
  } finally {
    (client.session.axios.defaults.httpsAgent as https.Agent | undefined)?.destroy();
  }
}

/**
 * The name this Node gives `group`, read off a socket of its own, without the SDK. Either it is the
 * group's own name, or Node reports nothing at all (Node 22, for a hybrid): anything else fails.
 */
async function nameNodeReports(server: Pick<PqServer, 'port'>, group: ServerGroup): Promise<string | undefined> {
  const socket = tls.connect({ host: '127.0.0.1', port: server.port, ca: pki.caCert, ecdhCurve: NODE_GROUP[group] });
  try {
    await once(socket, 'secureConnect');
    const info = socket.getEphemeralKeyInfo() as { name?: string };
    if (info.name === undefined) expect(info).toEqual({});
    else expect(info.name).toBe(NODE_GROUP[group]);
    return info.name;
  } finally {
    socket.destroy();
  }
}

/** One gRPC call; true when it reached the server (which answers UNIMPLEMENTED). */
async function grpcRoundTrip(server: PqServer): Promise<boolean> {
  // An IP literal, as for REST and AMQP: the SDK sends no ServerName for it
  // (Node 26 refuses one, issue #183) and verifies the certificate's IP SAN.
  const baseUrl = `https://127.0.0.1:${server.port}`;
  const requestsBefore = server.requests();
  const client = new AuthzGrpcClient(grpcSession(baseUrl), { baseUrl, customCa: pki.caCert });
  try {
    await client.checkAccess({ tenantId: 't', subjectId: 's', action: 'read', resourceId: 'r' }).catch(() => undefined);
    return eventually(() => server.requests() > requestsBefore, 1000);
  } finally {
    client.close();
  }
}

/** One AMQP dial with the SDK's socket options; true when the TLS handshake completed. */
async function amqpHandshake(server: PqServer): Promise<boolean> {
  const url = `amqps://127.0.0.1:${server.port}`;
  const handshakesBefore = server.handshakes();
  // The servers do not speak AMQP: the dial fails after (or during) the
  // handshake either way. Only the server's handshake count says which.
  const conn = await amqp
    .connect(url, { ...buildAmqpConnectOptions(url, { caCert: pki.caCert }), timeout: 5000 })
    .catch(() => undefined);
  await conn?.close().catch(() => undefined);
  return eventually(() => server.handshakes() > handshakesBefore, 1000);
}

describe('§6.2 capability query', () => {
  it('answers per shipped transport, without I/O, from the runtime', () => {
    expect(Object.keys(available).sort()).toEqual(['amqp', 'grpc', 'rest']);
    for (const value of Object.values(available)) expect(typeof value).toBe('boolean');
  });

  it("a Node-persona client reports its own REST agent; the default client in Node does too", () => {
    const nodeClient = createNodeClient({ baseUrl: 'https://axiam.test', tenantSlug: 'acme' });
    expect(nodeClient.postQuantumKexAvailable()).toEqual(available);
    const plain = new AxiamClient({ baseUrl: 'https://axiam.test', tenantSlug: 'acme' });
    expect(plain.postQuantumKexAvailable()).toEqual(available);
  });
});

describe('§6.2 required test 1 — hybrid-only server', () => {
  it('REST: succeeds with X25519MLKEM768 iff the query says rest', async (ctx) => {
    const server = serverOr('hybrid', (note) => ctx.skip(note));
    const { ok, group } = await restRoundTrip(server);
    expect(ok).toBe(available.rest);
    // Exactly the group where this Node names it, exactly "unknown" where it does not.
    expect(group).toBe(available.rest ? ((await nameNodeReports(server, 'hybrid')) ?? 'unknown') : undefined);
  }, 30_000);

  it.each(['p256hybrid', 'p384hybrid'] as const)('REST: a %s-only server is named the same way', async (kind) => {
    const server = await startPqServer(kind, pki);
    // The same OpenSSL serves and offers it; the Go helper does not serve these two.
    expect(server !== undefined).toBe(available.rest && process.env.AXIAM_PQ_TEST_SERVER !== 'go');
    if (server === undefined) return;
    try {
      const { ok, group } = await restRoundTrip(server);
      expect(ok).toBe(true);
      expect(group).toBe((await nameNodeReports(server, kind)) ?? 'unknown');
    } finally {
      await server.close();
    }
  }, 30_000);

  it('REST: a resumed session is named like a new one', async () => {
    expect(nodeCanServe('hybrid')).toBe(available.rest);
    if (!available.rest) return;
    let resumed = 0;
    const server = https.createServer(
      { cert: readFileSync(pki.certPath), key: readFileSync(pki.keyPath), ecdhCurve: NODE_GROUP.hybrid, minVersion: 'TLSv1.3' },
      (req, res) => {
        if ((req.socket as tls.TLSSocket).isSessionReused()) resumed += 1;
        res.end('{}');
      },
    );
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = (server.address() as AddressInfo).port;
    const client = createNodeClient({ baseUrl: `https://127.0.0.1:${port}`, tenantSlug: 'acme', customCa: pki.caCert });
    try {
      expect(client.negotiatedKeyExchangeGroup()).toBeUndefined();
      const expected = (await nameNodeReports({ port }, 'hybrid')) ?? 'unknown';
      for (let i = 0; i < 3; i += 1) {
        await client.session.axios.get('/api/v1/health');
        expect(client.negotiatedKeyExchangeGroup()).toBe(expected);
      }
      expect(resumed).toBe(2);
    } finally {
      (client.session.axios.defaults.httpsAgent as https.Agent).destroy();
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  }, 30_000);

  it('gRPC: the call reaches the server iff the query says grpc', async (ctx) => {
    const server = serverOr('hybrid', (note) => ctx.skip(note));
    expect(await grpcRoundTrip(server)).toBe(available.grpc);
  }, 30_000);

  it('AMQP: the TLS handshake completes iff the query says amqp', async (ctx) => {
    const server = serverOr('hybrid', (note) => ctx.skip(note));
    expect(await amqpHandshake(server)).toBe(available.amqp);
  }, 30_000);
});

describe('§6.2 required test 2 — X25519-only server', () => {
  it('REST: succeeds everywhere and reads x25519', async (ctx) => {
    const server = serverOr('x25519', (note) => ctx.skip(note));
    const { ok, group } = await restRoundTrip(server);
    expect(ok).toBe(true);
    expect(group).toBe('x25519');
  }, 30_000);

  it('gRPC: the call reaches the server', async (ctx) => {
    const server = serverOr('x25519', (note) => ctx.skip(note));
    expect(await grpcRoundTrip(server)).toBe(true);
  }, 30_000);

  it('AMQP: the TLS handshake completes', async (ctx) => {
    const server = serverOr('x25519', (note) => ctx.skip(note));
    expect(await amqpHandshake(server)).toBe(true);
  }, 30_000);
});

describe('§6.2 required test 3 — no global state', () => {
  it("Node's process-wide TLS defaults and https.globalAgent are unchanged", () => {
    // Runs after the describes above have built clients on all three
    // transports and completed their handshakes.
    expect(snapshotGlobalTls()).toEqual(before);
  });
});
