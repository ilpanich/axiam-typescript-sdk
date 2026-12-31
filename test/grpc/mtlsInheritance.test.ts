// CONTRACT.md §6.1 rule 4: a gRPC client takes over the customCa and the client
// identity of the client it belongs to. Real TLS 1.3 handshakes against local
// grpc-js servers that require a client certificate; all PKI is generated at run
// time. Each server trusts one client CA only, so a successful call also shows
// which identity was presented.

import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as grpc from '@grpc/grpc-js';
import { loadSync } from '@grpc/proto-loader';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { NetworkError, Sensitive } from '../../src/core/index.js';
import { AuthzGrpcClient, TokenGrpcClient, UserInfoGrpcClient } from '../../src/grpc/client.js';
import { createNodeSession } from '../../src/node/session.js';

const CHECK = { tenantId: randomUUID(), subjectId: randomUUID(), action: 'read', resourceId: randomUUID() };

const services = grpc.loadPackageDefinition(
  loadSync(
    ['authorization', 'userinfo', 'token'].map((name) =>
      fileURLToPath(new URL(`../../proto/axiam/v1/${name}.proto`, import.meta.url)),
    ),
    { keepCase: true, longs: String, arrays: true },
  ),
) as unknown as { axiam: { v1: Record<string, { service: grpc.ServiceDefinition }> } };

interface Identity {
  cert: string;
  key: string;
}

const dir = mkdtempSync(join(tmpdir(), 'axiam-grpc-mtls-'));
const read = (name: string): string => readFileSync(join(dir, name), 'utf8');
const openssl = (...args: string[]): void => {
  execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
};
const EC = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384', '-nodes'];

function makeCa(name: string): string {
  openssl('req', '-x509', ...EC, '-keyout', `${name}.key`, '-out', `${name}.crt`, '-days', '2', '-subj', `/CN=${name}`);
  return read(`${name}.crt`);
}

function makeLeaf(name: string, ca: string, san: string): Identity {
  openssl('req', ...EC, '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', `/CN=${name}`);
  writeFileSync(join(dir, `${name}.ext`), `subjectAltName=${san}\n`);
  openssl('x509', '-req', '-in', `${name}.csr`, '-CA', `${ca}.crt`, '-CAkey', `${ca}.key`, '-CAcreateserial',
    '-out', `${name}.crt`, '-days', '2', '-extfile', `${name}.ext`);
  return { cert: read(`${name}.crt`), key: read(`${name}.key`) };
}

let serverCa: string;
let otherCa: string;
let alice: Identity;
let bob: Identity;
/** Ports of the servers: each requires a client certificate from the named CA only. */
let trustsAlice: number;
let trustsBob: number;
const servers: grpc.Server[] = [];

async function startServer(clientCa: string, server: Identity): Promise<number> {
  const grpcServer = new grpc.Server();
  const answer = (value: object) => (_call: unknown, callback: grpc.sendUnaryData<object>) => callback(null, value);
  grpcServer.addService(services.axiam.v1.AuthorizationService.service, { CheckAccess: answer({ allowed: true }) });
  grpcServer.addService(services.axiam.v1.UserInfoService.service, { GetUserInfo: answer({ sub: 'subject' }) });
  grpcServer.addService(services.axiam.v1.TokenService.service, { ValidateToken: answer({ valid: true }) });
  const credentials = grpc.ServerCredentials.createSsl(
    Buffer.from(clientCa),
    [{ cert_chain: Buffer.from(server.cert), private_key: Buffer.from(server.key) }],
    true,
  );
  servers.push(grpcServer);
  return new Promise((resolve, reject) => {
    grpcServer.bindAsync('127.0.0.1:0', credentials, (error, port) => (error ? reject(error) : resolve(port)));
  });
}

beforeAll(async () => {
  serverCa = makeCa('server-ca');
  otherCa = makeCa('unrelated-ca');
  const aliceCa = makeCa('alice-ca');
  const bobCa = makeCa('bob-ca');
  const server = makeLeaf('server', 'server-ca', 'IP:127.0.0.1,DNS:localhost');
  alice = makeLeaf('alice', 'alice-ca', 'DNS:alice');
  bob = makeLeaf('bob', 'bob-ca', 'DNS:bob');
  trustsAlice = await startServer(aliceCa, server);
  trustsBob = await startServer(bobCa, server);
}, 60_000);

const closers: Array<() => void> = [];
afterEach(() => {
  for (const close of closers.splice(0)) close();
  vi.unstubAllEnvs();
});

afterAll(() => {
  for (const server of servers) server.forceShutdown();
  rmSync(dir, { recursive: true, force: true });
});

interface Tls {
  customCa?: string;
  clientCert?: string;
  clientKey?: string;
}

const withIdentity = (identity: Identity): Tls => ({ clientCert: identity.cert, clientKey: identity.key });

/** A session configured with `session`, and the three gRPC clients of it, given `explicit` of their own. */
function clientsOf(port: number, session: Tls, explicit: Tls = {}, host = 'localhost') {
  const baseUrl = `https://${host}:${port}`;
  const nodeSession = createNodeSession({ baseUrl, tenantSlug: 'acme', ...session });
  // getUserInfo and validateToken refuse to send without a caller credential.
  nodeSession.deviceAccessToken = new Sensitive(randomUUID());
  const options = { baseUrl, ...explicit };
  const authz = new AuthzGrpcClient(nodeSession, options);
  const userInfo = new UserInfoGrpcClient(nodeSession, options);
  const token = new TokenGrpcClient(nodeSession, options);
  closers.push(() => {
    authz.close();
    userInfo.close();
    token.close();
  });
  return {
    calls: [
      () => authz.checkAccess(CHECK),
      () => userInfo.getUserInfo(),
      () => token.validateToken(randomUUID()),
    ],
  };
}

async function accepted({ calls }: ReturnType<typeof clientsOf>): Promise<void> {
  for (const call of calls) await expect(call()).resolves.toBeDefined();
}

async function refused({ calls }: ReturnType<typeof clientsOf>): Promise<void> {
  for (const call of calls) await expect(call()).rejects.toBeInstanceOf(NetworkError);
}

describe('gRPC clients inherit the TLS material of their client (§6.1)', () => {
  it.each(['localhost', '127.0.0.1'])('inherits customCa and the client identity (%s)', async (host) => {
    await accepted(clientsOf(trustsAlice, { customCa: serverCa, ...withIdentity(alice) }, {}, host));
  });

  it('inherits the client identity beside an explicit customCa', async () => {
    await accepted(clientsOf(trustsAlice, withIdentity(alice), { customCa: serverCa }));
  });

  it('inherits customCa beside an explicit identity, which wins over the session identity', async () => {
    const session = { customCa: serverCa, ...withIdentity(alice) };
    await accepted(clientsOf(trustsBob, session, withIdentity(bob)));
    await refused(clientsOf(trustsAlice, session, withIdentity(bob)));
  });

  it('lets an explicit customCa win over the session customCa', async () => {
    await accepted(clientsOf(trustsAlice, { customCa: otherCa, ...withIdentity(alice) }, { customCa: serverCa }));
    await refused(clientsOf(trustsAlice, { customCa: serverCa, ...withIdentity(alice) }, { customCa: otherCa }));
  });

  it('adds an inherited customCa to the default roots instead of replacing them', async () => {
    vi.stubEnv('GRPC_DEFAULT_SSL_ROOTS_FILE_PATH', join(dir, 'server-ca.crt'));
    await accepted(clientsOf(trustsAlice, { customCa: otherCa, ...withIdentity(alice) }));
  });

  it.each(['clientCert', 'clientKey'] as const)('never completes an explicit %s from the session', (only) => {
    const session = { customCa: serverCa, ...withIdentity(alice) };
    expect(() => clientsOf(trustsAlice, session, { [only]: withIdentity(bob)[only] })).toThrow(/together/);
  });

  it('presents and trusts nothing extra when neither side configures it', async () => {
    await refused(clientsOf(trustsAlice, {}));
    await refused(clientsOf(trustsAlice, {}, { customCa: serverCa }));
    await refused(clientsOf(trustsAlice, {}, withIdentity(alice)));
  });
});
