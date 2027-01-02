// The gRPC clients against real grpc-js servers, over the wire.
//
// Neither side shares code with the SDK's own codec: the byte-level cases compare with messages
// `protoc --encode` made (testdata/protobuf-vectors.json), and the others serve the descriptors
// @grpc/proto-loader reads from `proto/`. A client that sends anything but protobuf fails both.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as grpc from '@grpc/grpc-js';
import { loadSync } from '@grpc/proto-loader';
import { CookieJar } from 'tough-cookie';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthError, AuthzError, NetworkError, resetRefreshGuard, Sensitive } from '../../src/core/index.js';
import { AuthzGrpcClient, TokenGrpcClient, UserInfoGrpcClient } from '../../src/grpc/client.js';
import { ACCESS_COOKIE } from '../../src/node/cookieJar.js';
import { createVerifier } from '../../src/node/jwks.js';
import { NodeSession } from '../../src/node/session.js';
import { TokenManager } from '../../src/node/tokenManager.js';
import { createSession } from '../../src/rest/session.js';

const TENANT = '11111111-1111-4111-8111-111111111111';
const SUBJECT = '22222222-2222-4222-8222-222222222222';
const RESOURCE = '33333333-3333-4333-8333-333333333333';
const CHECK = { tenantId: TENANT, subjectId: SUBJECT, action: 'read', resourceId: RESOURCE };

const { vectors } = JSON.parse(
  readFileSync(new URL('./testdata/protobuf-vectors.json', import.meta.url), 'utf8'),
) as { vectors: Record<string, { hex: string }> };
const vector = (name: string): Buffer => Buffer.from(vectors[name].hex, 'hex');

const services = grpc.loadPackageDefinition(
  loadSync(['authorization', 'userinfo', 'token'].map((name) => fileURLToPath(new URL(`../../proto/axiam/v1/${name}.proto`, import.meta.url))), {
    keepCase: true,
    longs: String,
    arrays: true,
  }),
) as unknown as { axiam: { v1: Record<string, { service: grpc.ServiceDefinition }> } };

const cleanup: Array<() => void> = [];

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {}); // the plaintext channel says so
});

afterEach(() => {
  for (const close of cleanup.splice(0)) close();
  vi.restoreAllMocks();
  resetRefreshGuard();
});

async function start(add: (server: grpc.Server) => void): Promise<string> {
  const server = new grpc.Server();
  add(server);
  cleanup.push(() => server.forceShutdown());
  const port = await new Promise<number>((resolve, reject) => {
    server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (error, bound) =>
      error ? reject(error) : resolve(bound),
    );
  });
  return `http://127.0.0.1:${port}`;
}

/** A server that answers every method with `answer` as it is, and keeps the bytes it received. */
async function rawServer(answer: Buffer): Promise<{ url: string; received: Buffer[] }> {
  const received: Buffer[] = [];
  const url = await start((server) => {
    for (const { service } of Object.values(services.axiam.v1).filter((entry) => entry.service)) {
      const raw = Object.fromEntries(
        Object.entries(service).map(([name, method]) => [
          name,
          { ...method, requestDeserialize: (bytes: Buffer) => bytes, responseSerialize: (bytes: Buffer) => bytes },
        ]),
      );
      const answerRaw: grpc.handleUnaryCall<Buffer, Buffer> = (call, callback) => {
        received.push(call.request);
        callback(null, answer);
      };
      server.addService(raw as grpc.ServiceDefinition, Object.fromEntries(Object.keys(raw).map((name) => [name, answerRaw])));
    }
  });
  return { url, received };
}

async function connect(url: string, cookieToken = 'caller-token') {
  const jar = new CookieJar();
  if (cookieToken) await jar.setCookie(`${ACCESS_COOKIE}=${cookieToken}; Path=/`, url);
  const options = { baseUrl: url, tenantSlug: 'acme' };
  const base = createSession(options);
  const tokenManager = new TokenManager(jar, url, base.tenantHeaderValue);
  await tokenManager.syncFromJar();
  const session = new NodeSession(options, base, tokenManager, createVerifier(url), jar);
  const channel = { baseUrl: url, allowInsecure: true };
  const clients = {
    session,
    authz: new AuthzGrpcClient(session, channel),
    userInfo: new UserInfoGrpcClient(session, channel),
    token: new TokenGrpcClient(session, channel),
  };
  cleanup.push(() => {
    clients.authz.close();
    clients.userInfo.close();
    clients.token.close();
  });
  return clients;
}

describe('gRPC messages are protobuf, byte for byte what protoc writes', () => {
  it.each([
    ['request', { ...CHECK, scope: 'admin' }],
    ['request-no-scope', { ...CHECK, subjectId: '' }],
    ['request-empty-scope', { ...CHECK, scope: '' }],
    // A plain JavaScript caller: null is no scope, not the scope "null".
    ['request-no-scope', { ...CHECK, subjectId: '', scope: null as unknown as undefined }],
  ])('CheckAccessRequest: %s', async (name, request) => {
    const { url, received } = await rawServer(vector('allow'));
    const { authz } = await connect(url);
    await expect(authz.checkAccess(request)).resolves.toEqual({ allowed: true, reason: undefined, reasonCode: 'allowed' });
    expect(received.map((bytes) => bytes.toString('hex'))).toEqual([vectors[name].hex]);
  });

  it.each([
    ['deny', { allowed: false, reason: 'denied by rule', reasonCode: 'denied_by_rule' }],
    ['deny-old-server', { allowed: false, reason: 'caller lacks permission', reasonCode: undefined }],
  ])('CheckAccessResponse: %s', async (name, decision) => {
    const { url } = await rawServer(vector(name));
    await expect((await connect(url)).authz.checkAccess(CHECK)).resolves.toEqual(decision);
  });

  // The recorded request holds two checks and the recorded response three results.
  const TWO = [{ ...CHECK, scope: 'admin' }, { ...CHECK, action: 'write' }];

  it('BatchCheckAccess sends the checks in order and refuses an answer of another length', async () => {
    const { url, received } = await rawServer(vector('batch-response'));
    const { authz } = await connect(url);
    await expect(authz.batchCheck(TWO)).rejects.toThrow('2 checks got 3 results');
    expect(received[0].toString('hex')).toBe(vectors['batch-request'].hex);
  });

  it('BatchCheckAccess returns the results in order', async () => {
    const { url } = await rawServer(vector('batch-response'));
    const { authz } = await connect(url);
    await expect(authz.batchCheck([...TWO, CHECK])).resolves.toEqual([
      { allowed: true, reason: undefined, reasonCode: 'allowed' },
      { allowed: false, reason: 'no grant', reasonCode: 'no_grant' },
      { allowed: false, reason: undefined, reasonCode: undefined },
    ]);
  });

  it.each([
    ['userinfo', { email: 'ada@example.com', preferredUsername: 'ada' }],
    ['userinfo-no-scopes', { email: undefined, preferredUsername: undefined }],
  ])('GetUserInfo: %s', async (name, claims) => {
    const { url, received } = await rawServer(vector(name));
    const info = await (await connect(url)).userInfo.getUserInfo();
    expect(info).toEqual({ sub: SUBJECT, tenantId: TENANT, orgId: RESOURCE, ...claims });
    expect(received[0].toString('hex')).toBe(vectors['userinfo-request'].hex);
  });

  const VALID = { valid: true, subjectId: SUBJECT, tenantId: TENANT, orgId: RESOURCE };
  it.each([
    ['validate', { ...VALID, exp: Number.MAX_SAFE_INTEGER, cnf: { 'x5t#S256': 'thumb', jkt: 'proof' }, tokenType: 'DPoP' }],
    // Present and empty is not absent (§10.3 rule 3).
    ['validate-empty-cnf', { ...VALID, exp: 1_800_000_000, cnf: {}, tokenType: 'Bearer' }],
    ['validate-invalid', { valid: false, subjectId: '', tenantId: '', orgId: '', exp: 0, cnf: undefined, tokenType: '' }],
  ])('ValidateToken: %s', async (name, validation) => {
    const { url, received } = await rawServer(vector(name));
    await expect((await connect(url)).token.validateToken('inspected-token')).resolves.toStrictEqual(validation);
    expect(received[0].toString('hex')).toBe(vectors['validate-request'].hex);
  });

  it('refuses an int64 a number cannot hold, instead of rounding it', async () => {
    const { url } = await rawServer(vector('validate-exp-too-large'));
    await expect((await connect(url)).token.validateToken('inspected-token')).rejects.toBeInstanceOf(NetworkError);
  });

  it('IntrospectToken: every field', async () => {
    const { url, received } = await rawServer(vector('introspect'));
    await expect((await connect(url)).token.introspectToken('inspected-token')).resolves.toStrictEqual({
      active: true,
      sub: SUBJECT,
      tenantId: TENANT,
      orgId: RESOURCE,
      iss: 'https://iam.example.com',
      iat: 5_000_000_000,
      exp: 5_000_000_900,
      jti: 'jti-1',
      scope: 'openid email',
      clientId: 'app',
      tokenType: 'Bearer',
      cnf: { 'x5t#S256': 'thumb' },
      permissions: [
        { resourceId: RESOURCE, resourceScopes: ['view', 'edit'], exp: 5_000_000_100 },
        { resourceId: SUBJECT, resourceScopes: [], exp: -1 },
      ],
      extExchangeIss: 'https://partner.example',
    });
    expect(received[0].toString('hex')).toBe(vectors['introspect-request'].hex);
  });

  it('skips the fields of a later server', async () => {
    // Fields 15 (varint), 16 (bytes), 17 (fixed32) and 18 (fixed64), before the known ones.
    const later = Buffer.from('7801' + '820102ffff' + '8d0101020304' + '91010102030405060708', 'hex');
    const { url } = await rawServer(Buffer.concat([later, vector('deny')]));
    const decision = await (await connect(url)).authz.checkAccess(CHECK);
    expect(decision).toEqual({ allowed: false, reason: 'denied by rule', reasonCode: 'denied_by_rule' });
  });

  it.each([
    ['a truncated message', vector('deny').subarray(0, -1)],
    ['a JSON answer', Buffer.from('{"allowed":true}')],
  ])('never reads %s as an allow', async (_name, answer) => {
    const { url } = await rawServer(answer);
    await expect((await connect(url)).authz.checkAccess(CHECK)).rejects.toBeInstanceOf(NetworkError);
  });
});

describe('gRPC clients against a server of the .proto files', () => {
  it('CheckAccess: members, metadata and the decision', async () => {
    const calls: Array<{ request: unknown; authorization: unknown; tenant: unknown }> = [];
    const url = await start((server) =>
      server.addService(services.axiam.v1.AuthorizationService.service, {
        CheckAccess(call: grpc.ServerUnaryCall<Record<string, string>, unknown>, callback: grpc.sendUnaryData<unknown>) {
          const { metadata, request } = call;
          calls.push({ request, authorization: metadata.get('authorization'), tenant: metadata.get('x-tenant-id') });
          callback(null, { allowed: request.scope === 'admin', reason_code: 'allowed' });
        },
      }),
    );
    const { authz } = await connect(url);
    await expect(authz.checkAccess({ ...CHECK, scope: 'admin' })).resolves.toMatchObject({ allowed: true });
    await expect(authz.checkAccess(CHECK)).resolves.toMatchObject({ allowed: false });
    const metadata = { authorization: ['Bearer caller-token'], tenant: ['acme'] };
    const request = { tenant_id: TENANT, subject_id: SUBJECT, action: 'read', resource_id: RESOURCE };
    expect(calls).toMatchObject([{ request: { ...request, scope: 'admin' }, ...metadata }, { request, ...metadata }]);
    expect(calls[1].request).not.toHaveProperty('scope');
  });

  it('ValidateToken and IntrospectToken: the inspected token and the 64-bit times', async () => {
    const url = await start((server) =>
      server.addService(services.axiam.v1.TokenService.service, {
        ValidateToken: (call: grpc.ServerUnaryCall<{ access_token: string }, unknown>, callback: grpc.sendUnaryData<unknown>) =>
          callback(null, { valid: call.request.access_token === 'good', exp: '5000000000' }),
        IntrospectToken: (_call: unknown, callback: grpc.sendUnaryData<unknown>) =>
          callback(null, { active: true, iat: '5000000000', permissions: [{ resource_id: RESOURCE, exp: '5000000001' }] }),
      }),
    );
    const { token } = await connect(url);
    await expect(token.validateToken('good')).resolves.toMatchObject({ valid: true, exp: 5_000_000_000, cnf: undefined });
    await expect(token.introspectToken('good')).resolves.toMatchObject({
      active: true,
      iat: 5_000_000_000,
      permissions: [{ resourceId: RESOURCE, resourceScopes: [], exp: 5_000_000_001 }],
    });
  });

  it('a service account signed in without a cookie session: userinfo, validate and introspect', async () => {
    const callers: unknown[] = [];
    const answer = (message: object) => (call: grpc.ServerUnaryCall<unknown, unknown>, callback: grpc.sendUnaryData<unknown>) => {
      callers.push(...call.metadata.get('authorization'));
      callback(null, message);
    };
    const url = await start((server) => {
      server.addService(services.axiam.v1.UserInfoService.service, { GetUserInfo: answer({ sub: SUBJECT }) });
      server.addService(services.axiam.v1.TokenService.service, {
        ValidateToken: answer({ valid: true }),
        IntrospectToken: answer({ active: true }),
      });
    });
    const { session, userInfo, token } = await connect(url, '');
    await expect(token.validateToken('t')).rejects.toBeInstanceOf(AuthError); // no credential at all
    expect(callers).toEqual([]);

    session.clientAccessToken = new Sensitive('service-account-token');
    await expect(userInfo.getUserInfo()).resolves.toMatchObject({ sub: SUBJECT });
    await expect(token.validateToken('t')).resolves.toMatchObject({ valid: true });
    await expect(token.introspectToken('t')).resolves.toMatchObject({ active: true });
    expect(callers).toEqual(Array(3).fill('Bearer service-account-token'));
  });

  it.each([
    [grpc.status.PERMISSION_DENIED, AuthzError],
    [grpc.status.UNAVAILABLE, NetworkError],
    [grpc.status.INVALID_ARGUMENT, NetworkError],
  ])('status %i keeps its error class', async (code, type) => {
    const url = await start((server) =>
      server.addService(services.axiam.v1.AuthorizationService.service, {
        CheckAccess: (_call: unknown, callback: grpc.sendUnaryData<unknown>) => callback({ code, details: 'no' }),
      }),
    );
    await expect((await connect(url)).authz.checkAccess(CHECK)).rejects.toBeInstanceOf(type);
  });

  it('UNAUTHENTICATED: one refresh, one repeat, then AuthError', async () => {
    let calls = 0;
    let refuse = 1;
    const url = await start((server) =>
      server.addService(services.axiam.v1.UserInfoService.service, {
        GetUserInfo(_call: unknown, callback: grpc.sendUnaryData<unknown>) {
          calls += 1;
          if (refuse-- > 0) callback({ code: grpc.status.UNAUTHENTICATED, details: 'expired' });
          else callback(null, { sub: SUBJECT, tenant_id: TENANT, org_id: RESOURCE });
        },
      }),
    );
    const { session, userInfo } = await connect(url);
    const refresh = vi.fn(async () => {});
    session.doRefresh = refresh;
    await expect(userInfo.getUserInfo()).resolves.toMatchObject({ sub: SUBJECT, email: undefined });
    expect([calls, refresh.mock.calls.length]).toEqual([2, 1]);
    refuse = 2;
    await expect(userInfo.getUserInfo()).rejects.toBeInstanceOf(AuthError);
    expect([calls, refresh.mock.calls.length]).toEqual([4, 2]);
  });
});
