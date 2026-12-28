// CONTRACT.md §6.2 rules 7 and 8 (contract 1.75 draft), required tests 4 and 5: the group order each
// transport's ClientHello carries, by default and with `preferStrongestKex`, and a handshake with a
// server that accepts only SecP256r1MLKEM768.

import { Sensitive } from '../../src/core/index.js';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import amqp from 'amqplib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildAmqpConnectOptions } from '../../src/amqp/transport.js';
import { AuthzGrpcClient } from '../../src/grpc/client.js';
import { createNodeClient, type NodeSession } from '../../src/node/session.js';
import { postQuantumKexAvailable } from '../../src/rest/pqKex.js';
import { generatePki, startPqServer, eventually, type Pki, type PqServer } from './pqServer.js';

const offered = postQuantumKexAvailable().rest;
const GROUP = {
  X25519MLKEM768: 0x11ec,
  SecP256r1MLKEM768: 0x11eb,
  SecP384r1MLKEM1024: 0x11ed,
  x25519: 29,
  secp256r1: 23,
  secp384r1: 24,
};
const PURE_ML_KEM = [0x0200, 0x0201, 0x0202];
const CLASSICAL_REST = [25, 30, 256, 257]; // secp521r1, x448, ffdhe2048, ffdhe3072

interface Hello {
  groups: number[];
  shares: number[];
}

/** `supported_groups` (10) and `key_share` (51) of a ClientHello record. */
function parseHello(data: Buffer): Hello {
  let at = 5 + 4 + 2 + 32; // record header, handshake header, version, random
  at += 1 + data[at]!; // session id
  at += 2 + data.readUInt16BE(at); // cipher suites
  at += 1 + data[at]!; // compression
  const end = at + 2 + data.readUInt16BE(at);
  at += 2;
  const hello: Hello = { groups: [], shares: [] };
  while (at < end) {
    const type = data.readUInt16BE(at);
    const length = data.readUInt16BE(at + 2);
    const body = data.subarray(at + 4, at + 4 + length);
    if (type === 10) for (let i = 2; i < body.length; i += 2) hello.groups.push(body.readUInt16BE(i));
    if (type === 51) for (let i = 2; i < body.length; i += 4 + body.readUInt16BE(i + 2)) hello.shares.push(body.readUInt16BE(i));
    at += 4 + length;
  }
  return hello;
}

/** The ClientHello `dial` sends to a local socket that answers nothing. */
async function helloFrom(dial: (port: number) => Promise<unknown>): Promise<Hello> {
  let received: Buffer | undefined;
  const server = net.createServer((socket) => {
    let data: Buffer = Buffer.alloc(0);
    socket.on('error', () => undefined);
    socket.on('data', (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      if (data.length >= 5 && data.length >= 5 + data.readUInt16BE(3)) {
        received = data;
        socket.destroy();
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await dial((server.address() as AddressInfo).port).catch(() => undefined);
    await eventually(() => received !== undefined);
  } finally {
    server.close();
  }
  return parseHello(received!);
}

type Dial = (port: number, preferStrongestKex: boolean) => Promise<unknown>;
const options = (port: number, preferStrongestKex: boolean) => ({
  baseUrl: `https://127.0.0.1:${port}`,
  tenantSlug: 'acme',
  retryEnabled: false,
  ...(preferStrongestKex ? { preferStrongestKex } : {}),
});

function nodeSession(port: number, p: boolean): NodeSession {
  const session = createNodeClient(options(port, p)).session as NodeSession;
  // A gRPC call without an access token is refused before it is sent.
  session.deviceAccessToken = new Sensitive('test-token');
  return session;
}

const TRANSPORTS: Array<[string, Dial]> = [
  ['REST', (port, p) => createNodeClient(options(port, p)).session.axios.get('/x', { timeout: 3000 })],
  [
    'JWKS',
    (port, p) =>
      nodeSession(port, p).jwksVerifier.verifyAccessToken(
        `${Buffer.from('{"alg":"EdDSA","kid":"k"}').toString('base64url')}.e30.AAAA`,
        { expectedTenantId: 't', acceptAnyTenantAudience: true },
      ),
  ],
  [
    'gRPC',
    async (port, p) => {
      const grpc = new AuthzGrpcClient(nodeSession(port, p), { baseUrl: options(port, p).baseUrl });
      try {
        await grpc.checkAccess({ tenantId: 't', subjectId: 's', action: 'read', resourceId: 'r' });
      } finally {
        grpc.close();
      }
    },
  ],
  [
    'AMQP',
    (port, p) => {
      const url = `amqps://127.0.0.1:${port}`;
      const tls = p ? { preferStrongestKex: true } : undefined;
      return amqp.connect(url, { ...buildAmqpConnectOptions(url, tls), timeout: 3000 });
    },
  ],
];

describe.skipIf(!offered)('§6.2 rules 7 and 8: the ClientHello', () => {
  it.each(TRANSPORTS)('%s: the default order (test 4)', async (_name, dial) => {
    const hello = await helloFrom((port) => dial(port, false));
    expect(hello.groups.slice(0, 6)).toEqual([
      GROUP.X25519MLKEM768,
      GROUP.SecP256r1MLKEM768,
      GROUP.SecP384r1MLKEM1024,
      GROUP.x25519,
      GROUP.secp256r1,
      GROUP.secp384r1,
    ]);
    expect(hello.groups.slice(6).sort((a, b) => a - b)).toEqual(CLASSICAL_REST);
    expect(hello.groups.filter((g) => PURE_ML_KEM.includes(g))).toEqual([]);
    expect(hello.shares).toEqual([GROUP.X25519MLKEM768, GROUP.x25519]);
  }, 30_000);

  it.each(TRANSPORTS)('%s: preferStrongestKex, and a client without it is unchanged (test 5)', async (_name, dial) => {
    const strongest = await helloFrom((port) => dial(port, true));
    expect(strongest.groups.slice(0, 3)).toEqual([
      GROUP.SecP384r1MLKEM1024,
      GROUP.X25519MLKEM768,
      GROUP.SecP256r1MLKEM768,
    ]);
    const other = await helloFrom((port) => dial(port, false));
    expect(other.groups[0]).toBe(GROUP.X25519MLKEM768);
    expect(postQuantumKexAvailable()).toEqual({ rest: true, grpc: true, amqp: true });
  }, 30_000);
});

describe('§6.2 test 4 and 5: handshakes', () => {
  let pki: Pki;
  let p256hybrid: PqServer | undefined;
  let x25519: PqServer | undefined;
  beforeAll(async () => {
    pki = generatePki();
    p256hybrid = await startPqServer('p256hybrid', pki);
    x25519 = await startPqServer('x25519', pki);
  }, 120_000);
  afterAll(async () => {
    await p256hybrid?.close();
    await x25519?.close();
    pki?.cleanup();
  });

  const rest = (server: PqServer, preferStrongestKex: boolean) =>
    createNodeClient({ ...options(server.port, preferStrongestKex), customCa: pki.caCert }).session.axios.get(
      '/x',
      { timeout: 10_000 },
    );

  it('a SecP256r1MLKEM768-only server is reached (REST, gRPC, AMQP)', async (ctx) => {
    if (!p256hybrid || !offered) ctx.skip('needs OpenSSL >= 3.5');
    const server = p256hybrid!;
    await expect(rest(server, false)).resolves.toMatchObject({ status: 200 });

    const requests = server.requests();
    const grpc = new AuthzGrpcClient(nodeSession(server.port, false), { baseUrl: options(server.port, false).baseUrl, customCa: pki.caCert });
    await grpc.checkAccess({ tenantId: 't', subjectId: 's', action: 'read', resourceId: 'r' }).catch(() => undefined);
    grpc.close();
    expect(await eventually(() => server.requests() > requests)).toBe(true);

    const handshakes = server.handshakes();
    const url = `amqps://127.0.0.1:${server.port}`;
    await amqp.connect(url, { ...buildAmqpConnectOptions(url, { caCert: pki.caCert }), timeout: 5000 }).catch(() => undefined);
    expect(await eventually(() => server.handshakes() > handshakes)).toBe(true);
  }, 60_000);

  it('an X25519-only server is reached with the setting on', async (ctx) => {
    if (!x25519) ctx.skip('no X25519-only server');
    await expect(rest(x25519!, true)).resolves.toMatchObject({ status: 200 });
  }, 30_000);
});
