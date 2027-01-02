// Issue #183: a gRPC client dialling an IP-literal target. grpc-js sends its
// target host as the TLS ServerName, and Node 26 refuses an IP address there
// (RFC 6066 §3), so before the fix every call to `https://127.0.0.1:…` failed
// with UNAVAILABLE on Node 26. These tests dial a local TLS server by IP and
// assert that the call reaches it, that no ServerName was sent, and that
// verification against the certificate's IP SANs stays strict (§6).

import { Sensitive } from '../../src/core/index.js';
import { readFileSync } from 'node:fs';
import { createSecureServer, type Http2SecureServer } from 'node:http2';
import type { AddressInfo, Socket } from 'node:net';
import type { TLSSocket } from 'node:tls';
import * as grpc from '@grpc/grpc-js';
import { CookieJar } from 'tough-cookie';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AuthzGrpcClient, buildAuthorizationServiceClient } from '../../src/grpc/client.js';
import { IpTargetChannelCredentials, isIpTarget, targetHost } from '../../src/grpc/ipTargetCredentials.js';
import { NodeSession } from '../../src/node/session.js';
import { createSession } from '../../src/rest/session.js';
import { TokenManager } from '../../src/node/tokenManager.js';
import { createVerifier } from '../../src/node/jwks.js';
import { eventually, generatePki, type Pki } from '../node/pqServer.js';

interface TestServer {
  port: number;
  requests(): number;
  /** The ServerName each handshake carried (`false` or `null`: none). */
  serverNames(): Array<string | false | null>;
  close(): Promise<void>;
}

/** A TLS h2 server on 127.0.0.1 answering every gRPC call with UNIMPLEMENTED. */
async function startServer(pki: Pki): Promise<TestServer> {
  let requests = 0;
  const serverNames: Array<string | false | null> = [];
  const server: Http2SecureServer = createSecureServer(
    { key: readFileSync(pki.keyPath), cert: readFileSync(pki.certPath) },
    (_req, res) => {
      requests += 1;
      res.writeHead(200, { 'content-type': 'application/grpc' });
      res.addTrailers({ 'grpc-status': '12', 'grpc-message': 'unimplemented' });
      res.end();
    },
  );
  server.on('secureConnection', (socket: TLSSocket) => {
    serverNames.push(socket.servername);
  });
  server.on('tlsClientError', () => undefined);
  server.on('sessionError', () => undefined);
  const sockets = new Set<Socket>();
  server.on('connection', (s: Socket) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    requests: () => requests,
    serverNames: () => serverNames,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

function session(baseUrl: string): NodeSession {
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

/**
 * One CheckAccess call; resolves to the message of the error it ended with
 * (the server answers every call with UNIMPLEMENTED, so there always is one).
 */
async function call(baseUrl: string, caCert: string): Promise<string> {
  const client = new AuthzGrpcClient(session(baseUrl), { baseUrl, customCa: caCert });
  try {
    await client.checkAccess({ tenantId: 't', subjectId: 's', action: 'read', resourceId: 'r' });
    return 'OK';
  } catch (error) {
    return (error as Error).message;
  } finally {
    client.close();
  }
}

describe('gRPC to an IP-literal target (issue #183)', () => {
  let ipPki: Pki;
  let dnsOnlyPki: Pki;
  let ipServer: TestServer;
  let dnsOnlyServer: TestServer;

  beforeAll(async () => {
    ipPki = generatePki('IP:127.0.0.1');
    dnsOnlyPki = generatePki('DNS:localhost');
    ipServer = await startServer(ipPki);
    dnsOnlyServer = await startServer(dnsOnlyPki);
  }, 60_000);

  afterAll(async () => {
    await ipServer?.close();
    await dnsOnlyServer?.close();
    ipPki?.cleanup();
    dnsOnlyPki?.cleanup();
  });

  it('reaches the server, verified against the IP SAN, and sends no ServerName', async () => {
    const before = ipServer.requests();
    const message = await call(`https://127.0.0.1:${ipServer.port}`, ipPki.caCert);
    expect(message).toMatch(/unimplemented/);
    expect(await eventually(() => ipServer.requests() > before, 1000)).toBe(true);
    expect(ipServer.serverNames().length).toBeGreaterThan(0);
    expect(ipServer.serverNames().every((name) => !name)).toBe(true);
  });

  it('stays strict: a certificate that does not name the IP is refused (§6)', async () => {
    const before = dnsOnlyServer.requests();
    const message = await call(`https://127.0.0.1:${dnsOnlyServer.port}`, dnsOnlyPki.caCert);
    expect(message).not.toMatch(/unimplemented/);
    expect(dnsOnlyServer.requests()).toBe(before);
  });

  it('stays strict: an untrusted CA is refused (§6)', async () => {
    const before = ipServer.requests();
    const message = await call(`https://127.0.0.1:${ipServer.port}`, dnsOnlyPki.caCert);
    expect(message).not.toMatch(/unimplemented/);
    expect(ipServer.requests()).toBe(before);
  });
});

describe('credentials choice by target', () => {
  function credentialsFor(baseUrl: string): grpc.ChannelCredentials {
    let captured: grpc.ChannelCredentials | undefined;
    // The session's own base URL is its REST one; `grpcs` names a gRPC target only.
    const rest = baseUrl.replace('grpcs:', 'https:');
    const client = new AuthzGrpcClient(session(rest), { baseUrl }, (url, credentials, interceptors) => {
      captured = credentials;
      return buildAuthorizationServiceClient(url, credentials, interceptors);
    });
    client.close();
    return captured!;
  }

  it('uses the SNI-less credentials for IPv4 and IPv6 literals', () => {
    expect(credentialsFor('https://10.0.0.5:50051')).toBeInstanceOf(IpTargetChannelCredentials);
    expect(credentialsFor('grpcs://[::1]:50051')).toBeInstanceOf(IpTargetChannelCredentials);
  });

  it("keeps grpc-js's own credentials for a hostname", () => {
    expect(credentialsFor('https://axiam-grpc.test:50051')).not.toBeInstanceOf(IpTargetChannelCredentials);
  });

  it('parses the host out of the base URL', () => {
    expect(targetHost('https://[::1]:50051')).toBe('::1');
    expect(targetHost('https://10.0.0.5')).toBe('10.0.0.5');
    expect(isIpTarget('https://[2001:db8::1]:443')).toBe(true);
    expect(isIpTarget('https://localhost:443')).toBe(false);
    expect(isIpTarget('https://10.0.0.5.example:443')).toBe(false);
  });

  it('refuses to be built for a hostname', () => {
    expect(() => new IpTargetChannelCredentials(undefined as never, 'localhost')).toThrow(/IP address/);
  });
});
