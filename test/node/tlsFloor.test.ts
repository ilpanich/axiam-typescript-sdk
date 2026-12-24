// CONTRACT.md §6.3 (contract 1.73) — TLS 1.3 minimum. Per transport the SDK
// builds (REST, gRPC, AMQP, JWKS), against local servers this file starts (see
// ./pqServer.ts), trusting their certificate through `customCa` (§6): a server
// capped at TLS 1.2 is refused, and a TLS 1.3 server is reached. The §6.2
// "no global state" test (test/node/pqKex.test.ts) covers rule 2.

import { Sensitive } from '../../src/core/index.js';
import https from 'node:https';
import tls from 'node:tls';
import { CookieJar } from 'tough-cookie';
import amqp from 'amqplib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AxiamClient } from '../../src/rest/client.js';
import { createNodeClient, NodeSession } from '../../src/node/session.js';
import { createSession } from '../../src/rest/session.js';
import { TokenManager } from '../../src/node/tokenManager.js';
import { createVerifier } from '../../src/node/jwks.js';
import { AuthzGrpcClient, grpcSecureContextOptions } from '../../src/grpc/client.js';
import { buildAmqpConnectOptions } from '../../src/amqp/transport.js';
import { eventually, generatePki, startVersionServer, type Pki, type PqServer } from './pqServer.js';

type Version = 'TLSv1.2' | 'TLSv1.3';

let pki: Pki;
const servers = {} as Record<Version, PqServer>;
const globalMinBefore = tls.DEFAULT_MIN_VERSION;

beforeAll(async () => {
  pki = generatePki();
  servers['TLSv1.2'] = await startVersionServer('TLSv1.2', pki);
  servers['TLSv1.3'] = await startVersionServer('TLSv1.3', pki);
}, 60_000);

afterAll(async () => {
  for (const server of Object.values(servers)) await server?.close();
  pki?.cleanup();
});

const baseUrlOf = (server: PqServer): string => `https://127.0.0.1:${server.port}`;

/** One REST GET; true when it reached the server. */
async function restRoundTrip(client: AxiamClient): Promise<boolean> {
  try {
    const res = await client.session.axios.get('/api/v1/health', { timeout: 10_000 });
    return res.status === 200;
  } catch {
    return false;
  } finally {
    (client.session.axios.defaults.httpsAgent as https.Agent | undefined)?.destroy();
  }
}

/** One gRPC call; true when it reached the server (which answers UNIMPLEMENTED). */
async function grpcRoundTrip(server: PqServer): Promise<boolean> {
  const baseUrl = baseUrlOf(server);
  const requestsBefore = server.requests();
  const jar = new CookieJar();
  const base = createSession({ baseUrl, tenantSlug: 'acme' });
  const session = new NodeSession(
    { baseUrl, tenantSlug: 'acme' },
    base,
    new TokenManager(jar, baseUrl, base.tenantHeaderValue),
    createVerifier(baseUrl),
    jar,
  );
  // A gRPC call without an access token is refused before it is sent.
  session.deviceAccessToken = new Sensitive('test-token');
  const client = new AuthzGrpcClient(session, { baseUrl, customCa: pki.caCert });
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
  // The server does not speak AMQP: only its handshake count says whether TLS completed.
  const conn = await amqp
    .connect(url, { ...buildAmqpConnectOptions(url, { caCert: pki.caCert }), timeout: 5000 })
    .catch(() => undefined);
  await conn?.close().catch(() => undefined);
  return eventually(() => server.handshakes() > handshakesBefore, 1000);
}

/** One JWKS fetch through a verifier; true when it reached the server (whose body is not a JWKS). */
async function jwksFetch(server: PqServer): Promise<boolean> {
  const requestsBefore = server.requests();
  const verifier = createVerifier(baseUrlOf(server), { ca: pki.caCert });
  // A JWS-shaped token with an unknown kid makes the verifier fetch the key set.
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: 'k' })).toString('base64url');
  await verifier.verifyAccessToken(`${header}.e30.c2ln`, { expectedTenantId: 't', acceptAnyTenantAudience: true }).catch(() => undefined);
  return eventually(() => server.requests() > requestsBefore, 1000);
}

describe.each([
  ['TLSv1.2', false],
  ['TLSv1.3', true],
] as const)('§6.3 against a %s-only server', (version, reached) => {
  const verb = reached ? 'is reached' : 'is refused';

  it(`REST (Node persona) ${verb}`, async () => {
    const client = createNodeClient({ baseUrl: baseUrlOf(servers[version]), tenantSlug: 'acme', customCa: pki.caCert });
    expect(await restRoundTrip(client)).toBe(reached);
  }, 30_000);

  it(`REST (default client) ${verb}`, async () => {
    const client = new AxiamClient({ baseUrl: baseUrlOf(servers[version]), tenantSlug: 'acme', customCa: pki.caCert });
    expect(await restRoundTrip(client)).toBe(reached);
  }, 30_000);

  it(`gRPC ${verb}`, async () => {
    expect(await grpcRoundTrip(servers[version])).toBe(reached);
  }, 30_000);

  it(`AMQP ${verb}`, async () => {
    expect(await amqpHandshake(servers[version])).toBe(reached);
  }, 30_000);

  it(`JWKS fetch ${verb}`, async () => {
    expect(await jwksFetch(servers[version])).toBe(reached);
  }, 30_000);
});

describe('§6.3 the floor is per client, on every SDK-built TLS option set', () => {
  it('each transport carries minVersion TLSv1.3, also without TLS material', () => {
    const agent = new AxiamClient({ baseUrl: 'https://axiam.test', tenantSlug: 'acme' }).session.axios.defaults
      .httpsAgent as https.Agent;
    expect((agent.options as { minVersion?: string }).minVersion).toBe('TLSv1.3');
    expect(grpcSecureContextOptions(undefined, undefined).minVersion).toBe('TLSv1.3');
    expect(buildAmqpConnectOptions('amqps://broker.test').minVersion).toBe('TLSv1.3');
    agent.destroy();
  });

  it("never touches Node's process-wide default", () => {
    expect(tls.DEFAULT_MIN_VERSION).toBe(globalMinBefore);
  });
});
