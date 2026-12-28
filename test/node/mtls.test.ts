// §6.1 mutual-TLS end-to-end (Node only): a real TLS socket, so msw (which
// mocks the socket and never performs a TLS handshake) cannot cover this. We
// stand up a Node https server that REQUIRES a client certificate
// (requestCert + rejectUnauthorized) and prove that:
//   - an AxiamClient configured with customCa (server trust) + clientCert/
//     clientKey (client identity) completes a request (200), and
//   - the same client WITHOUT a client certificate fails the handshake and
//     the failure is mapped to NetworkError (§2).
//
// The test PKI is generated at run time by shelling out to `openssl` into an
// OS temp dir; nothing is committed. This file is Node-only (default vitest
// environment: node) — it require()s node:https / node:child_process directly.

import { execFileSync } from 'node:child_process';
import { createServer, type Server } from 'node:https';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AxiamClient } from '../../src/rest/client.js';
import { createNodeClient } from '../../src/node/session.js';
import { NetworkError } from '../../src/core/index.js';

interface Pki {
  caCert: string;
  serverKey: string;
  serverCert: string;
  clientKey: string;
  clientCert: string;
}

function openssl(args: string[], cwd: string): void {
  execFileSync('openssl', args, { cwd, stdio: 'pipe' });
}

/** Generate a CA plus a server cert (SAN IP:127.0.0.1) and a client cert, all CA-signed. */
function generatePki(dir: string): Pki {
  // Root CA.
  openssl(
    ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt',
      '-days', '2', '-subj', '/CN=AXIAM Test CA'],
    dir,
  );
  // Server cert with a 127.0.0.1 SAN so the client can verify the hostname.
  openssl(
    ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
    dir,
  );
  openssl(
    ['x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
      '-out', 'server.crt', '-days', '2', '-copy_extensions', 'copyall'],
    dir,
  );
  // Client identity cert, signed by the same CA.
  openssl(
    ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'client.key', '-out', 'client.csr',
      '-subj', '/CN=axiam-device-1'],
    dir,
  );
  openssl(
    ['x509', '-req', '-in', 'client.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
      '-out', 'client.crt', '-days', '2'],
    dir,
  );
  const read = (f: string): string => readFileSync(join(dir, f), 'utf8');
  return {
    caCert: read('ca.crt'),
    serverKey: read('server.key'),
    serverCert: read('server.crt'),
    clientKey: read('client.key'),
    clientCert: read('client.crt'),
  };
}

// A minimal well-formed login-success body so client.login() resolves to the
// authenticated branch on the mTLS-authenticated request.
const LOGIN_SUCCESS_BODY = JSON.stringify({
  user: { id: 'device-1', username: 'axiam-device-1', email: 'device-1@axiam.test' },
  session_id: 'sess-1',
  expires_in: 900,
});

describe('mutual TLS end-to-end (§6.1, Node only)', () => {
  let dir: string;
  let pki: Pki;
  let server: Server;
  let baseUrl: string;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'axiam-mtls-'));
    pki = generatePki(dir);

    server = createServer(
      {
        key: pki.serverKey,
        cert: pki.serverCert,
        ca: pki.caCert, // CA the presented client cert must chain to
        requestCert: true,
        rejectUnauthorized: true, // reject any client that does not present a valid cert
      },
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'axiam_access=t; Path=/; HttpOnly' });
        res.end(LOGIN_SUCCESS_BODY);
      },
    );

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    baseUrl = `https://127.0.0.1:${port}`;
  });

  afterAll(() => {
    server?.close();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a client presenting its certificate completes the request (200)', async () => {
    const client = new AxiamClient({
      baseUrl,
      tenantSlug: 'acme',
      customCa: pki.caCert,
      clientCert: pki.clientCert,
      clientKey: pki.clientKey,
    });

    const result = await client.login('device-1@axiam.test', 'irrelevant');
    expect(result.status).toBe('authenticated');
  });

  it('a client WITHOUT a client certificate fails the handshake (mapped to NetworkError)', async () => {
    const client = new AxiamClient({
      baseUrl,
      tenantSlug: 'acme',
      customCa: pki.caCert,
      // no clientCert/clientKey — the server requires one
    });

    await expect(client.login('device-1@axiam.test', 'irrelevant')).rejects.toBeInstanceOf(
      NetworkError,
    );
  });

  // The two cases above exercise the BROWSER persona (`new AxiamClient(...)`,
  // no cookie jar) — which is not the persona anyone actually uses under Node,
  // and not the one that was broken. `createNodeClient` swaps in a jar-aware
  // agent, and until this was fixed that swap either threw
  // ("axios-cookiejar-support does not support for use with other
  // http(s).Agent") or silently discarded the TLS material, so customCa and
  // §6.1 client certificates were unusable in the Node persona while these
  // browser-persona tests stayed green. Cover the persona that ships.
  it('the NODE persona presents its certificate and completes the request (200)', async () => {
    const client = createNodeClient({
      baseUrl,
      tenantSlug: 'acme',
      customCa: pki.caCert,
      clientCert: pki.clientCert,
      clientKey: pki.clientKey,
    });

    const result = await client.login('device-1@axiam.test', 'irrelevant');
    expect(result.status).toBe('authenticated');
  });

  it('the NODE persona WITHOUT a client certificate fails the handshake', async () => {
    const client = createNodeClient({
      baseUrl,
      tenantSlug: 'acme',
      customCa: pki.caCert,
      // no clientCert/clientKey — the server requires one
    });

    await expect(client.login('device-1@axiam.test', 'irrelevant')).rejects.toBeInstanceOf(
      NetworkError,
    );
  });

  it('the NODE persona still trusts customCa alone when the server asks for no cert', async () => {
    // Guards the other half of the same fix: customCa (§6, no client identity)
    // has to survive the jar-aware agent swap too.
    const plainServer = createServer(
      { key: pki.serverKey, cert: pki.serverCert },
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'axiam_access=t; Path=/; HttpOnly' });
        res.end(LOGIN_SUCCESS_BODY);
      },
    );
    await new Promise<void>((resolve) => plainServer.listen(0, '127.0.0.1', resolve));
    const port = (plainServer.address() as AddressInfo).port;
    try {
      const client = createNodeClient({
        baseUrl: `https://127.0.0.1:${port}`,
        tenantSlug: 'acme',
        customCa: pki.caCert,
      });
      const result = await client.login('device-1@axiam.test', 'irrelevant');
      expect(result.status).toBe('authenticated');
    } finally {
      plainServer.close();
    }
  });
});

// Contract 1.71 §34.15 (d) and (e): a §6.1 client identity on an ECDSA P-384
// or P-521 key (PEM PKCS#8, under a CA of the same curve) loads and is
// presented, and an AXIAM listener whose own certificate is P-384 / P-521
// under such a CA, trusted through customCa, verifies like any other. Node's
// TLS is OpenSSL, which signs and verifies with both curves, so there is no
// construction-time refusal to test here. The PKI is generated at run time,
// as above; nothing is committed.
interface EcPki extends Pki {
  /** The curve the server read off the presented client certificate. */
  presented: string[];
}

function generateEcPki(dir: string, curve: 'P-384' | 'P-521', digest: string): Omit<EcPki, 'presented'> {
  const ec = ['-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${curve}`, '-nodes'];
  openssl(['req', '-x509', ...ec, `-${digest}`, '-keyout', 'ca.key', '-out', 'ca.crt',
    '-days', '2', '-subj', `/CN=AXIAM Test ${curve} CA`], dir);
  openssl(['req', ...ec, '-keyout', 'server.key', '-out', 'server.csr',
    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], dir);
  openssl(['x509', '-req', `-${digest}`, '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
    '-CAcreateserial', '-out', 'server.crt', '-days', '2', '-copy_extensions', 'copyall'], dir);
  openssl(['req', ...ec, '-keyout', 'client.key', '-out', 'client.csr',
    '-subj', '/CN=axiam-device-1'], dir);
  openssl(['x509', '-req', `-${digest}`, '-in', 'client.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
    '-CAcreateserial', '-out', 'client.crt', '-days', '2'], dir);
  const read = (f: string): string => readFileSync(join(dir, f), 'utf8');
  return {
    caCert: read('ca.crt'),
    serverKey: read('server.key'),
    serverCert: read('server.crt'),
    clientKey: read('client.key'),
    clientCert: read('client.crt'),
  };
}

describe.each([
  { curve: 'P-384' as const, digest: 'sha384', level: 'MUST' },
  { curve: 'P-521' as const, digest: 'sha512', level: 'SHOULD' },
])('mutual TLS with an ECDSA $curve identity and chain (§34.15 (d)/(e), $level)', ({ curve, digest }) => {
  let dir: string;
  let pki: EcPki;
  let server: Server;
  let baseUrl: string;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), `axiam-mtls-${curve}-`));
    pki = { ...generateEcPki(dir, curve, digest), presented: [] };
    server = createServer(
      { key: pki.serverKey, cert: pki.serverCert, ca: pki.caCert, requestCert: true, rejectUnauthorized: true },
      (req, res) => {
        const peer = (req.socket as import('node:tls').TLSSocket).getPeerCertificate();
        pki.presented.push(String(peer.nistCurve ?? peer.asn1Curve));
        res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'axiam_access=t; Path=/; HttpOnly' });
        res.end(LOGIN_SUCCESS_BODY);
      },
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(() => {
    server?.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('the client key is a PEM PKCS#8 key', () => {
    expect(pki.clientKey).toContain('-----BEGIN PRIVATE KEY-----');
  });

  it('the browser persona presents the identity and verifies the server chain (200)', async () => {
    pki.presented.length = 0;
    const client = new AxiamClient({
      baseUrl, tenantSlug: 'acme', customCa: pki.caCert, clientCert: pki.clientCert, clientKey: pki.clientKey,
    });
    const result = await client.login('device-1@axiam.test', 'irrelevant');
    expect(result.status).toBe('authenticated');
    expect(pki.presented).toEqual([curve]);
  });

  it('the NODE persona presents the identity and verifies the server chain (200)', async () => {
    pki.presented.length = 0;
    const client = createNodeClient({
      baseUrl, tenantSlug: 'acme', customCa: pki.caCert, clientCert: pki.clientCert, clientKey: pki.clientKey,
    });
    const result = await client.login('device-1@axiam.test', 'irrelevant');
    expect(result.status).toBe('authenticated');
    expect(pki.presented).toEqual([curve]);
  });

  it('a server chain not trusted through customCa is still refused', async () => {
    const client = createNodeClient({
      baseUrl, tenantSlug: 'acme', clientCert: pki.clientCert, clientKey: pki.clientKey,
    });
    await expect(client.login('device-1@axiam.test', 'irrelevant')).rejects.toBeInstanceOf(NetworkError);
  });
});
