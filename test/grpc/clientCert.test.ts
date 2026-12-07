// §6.1 mTLS on the gRPC transport: AuthzGrpcClient must put the client
// cert+key into the channel's secure context — the SAME strict verification
// as without one, just additionally presenting a client identity. No RPC is
// issued; only the credentials inputs are inspected.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as grpc from '@grpc/grpc-js';
import { CookieJar } from 'tough-cookie';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthzGrpcClient, grpcSecureContextOptions } from '../../src/grpc/client.js';
import { resolveClientIdentity, type ClientIdentity } from '../../src/core/index.js';
import { NodeSession } from '../../src/node/session.js';
import { createSession } from '../../src/rest/session.js';
import { TokenManager } from '../../src/node/tokenManager.js';
import { createVerifier } from '../../src/node/jwks.js';

const BASE_URL = 'https://axiam-grpc.test:8443';

// Non-secret placeholders: these tests only check that the PEM markers pass
// validation and that cert/key values are forwarded into the channel's TLS context — no real
// key material is committed (markers assembled from parts so scanners don't match).
const PEM_BEGIN = '-----BEGIN ';
const PEM_END = '-----END ';
const CERT_PEM = `${PEM_BEGIN}CERTIFICATE-----\nplaceholder-not-a-real-certificate\n${PEM_END}CERTIFICATE-----`;

const KEY_PEM = `${PEM_BEGIN}PRIVATE KEY-----\nplaceholder-marker-validation-only-not-a-real-key\n${PEM_END}PRIVATE KEY-----`;

const CA_PEM = `${PEM_BEGIN}CERTIFICATE-----\nplaceholder-not-a-real-ca-certificate\n${PEM_END}CERTIFICATE-----`;

function buildSession(): NodeSession {
  const jar = new CookieJar();
  const base = createSession({ baseUrl: BASE_URL, tenantSlug: 'acme' });
  const tokenManager = new TokenManager(jar, BASE_URL, base.tenantHeaderValue);
  const jwksVerifier = createVerifier(BASE_URL);
  return new NodeSession({ baseUrl: BASE_URL, tenantSlug: 'acme' }, base, tokenManager, jwksVerifier, jar);
}

afterEach(() => vi.restoreAllMocks());

describe('AuthzGrpcClient mTLS credentials (§6.1)', () => {
  // §6.2: the channel's secure context is built by the SDK (grpc-js's
  // createSsl takes no group list) from exactly createSsl's inputs, so the
  // §6.1 assertions are made on those inputs. Placeholder PEMs never reach
  // OpenSSL here; the real-material handshake is below and in
  // test/node/pqKex.test.ts.
  const identity = (): ClientIdentity => resolveClientIdentity({ clientCert: CERT_PEM, clientKey: KEY_PEM })!;

  it('passes cert+key and no root certs when no customCa is set', () => {
    const opts = grpcSecureContextOptions(undefined, identity());
    // As grpc-js's createSsl: no root certs of its own, unless GRPC_DEFAULT_SSL_ROOTS_FILE_PATH names some.
    const envRoots = process.env.GRPC_DEFAULT_SSL_ROOTS_FILE_PATH;
    expect(opts.ca).toEqual(envRoots ? readFileSync(envRoots) : undefined);
    expect(Buffer.isBuffer(opts.key)).toBe(true);
    expect(Buffer.isBuffer(opts.cert)).toBe(true);
    expect((opts.key as Buffer).toString('utf8')).toContain('PRIVATE KEY');
    expect((opts.cert as Buffer).toString('utf8')).toContain('BEGIN CERTIFICATE');
  });

  it('passes the customCa root certs alongside the client identity when both are set', () => {
    const opts = grpcSecureContextOptions(CA_PEM, identity());
    expect(Buffer.isBuffer(opts.ca)).toBe(true);
    expect((opts.ca as Buffer).toString('utf8')).toContain('BEGIN CERTIFICATE');
    expect(Buffer.isBuffer(opts.key)).toBe(true);
    expect(Buffer.isBuffer(opts.cert)).toBe(true);
  });

  it('does not pass a private key when no client identity is configured', () => {
    const opts = grpcSecureContextOptions(undefined, undefined);
    expect(opts).not.toHaveProperty('key');
    expect(opts).not.toHaveProperty('cert');
    expect(opts).not.toHaveProperty('rejectUnauthorized');
    // Default secure channel: built from the SDK's own context, never createInsecure.
    const spy = vi.spyOn(grpc.ChannelCredentials, 'createFromSecureContext');
    const client = new AuthzGrpcClient(buildSession(), { baseUrl: BASE_URL });
    expect(spy).toHaveBeenCalledTimes(1);
    expect((spy.mock.results[0]!.value as grpc.ChannelCredentials)._isSecure()).toBe(true);
    client.close();
  });

  it('throws when only clientCert is configured (one-of, §6.1)', () => {
    expect(
      () => new AuthzGrpcClient(buildSession(), { baseUrl: BASE_URL, clientCert: CERT_PEM }),
    ).toThrow(/together/);
  });

  it('never relaxes the plaintext-refusal path (identity does not enable insecure)', () => {
    expect(
      () =>
        new AuthzGrpcClient(buildSession(), {
          baseUrl: 'http://axiam-grpc.test',
          clientCert: CERT_PEM,
          clientKey: KEY_PEM,
        }),
    ).toThrow(/refuses to open an insecure/);
  });
});

// Contract 1.71 §34.15 (d): an ECDSA P-384 (MUST) or P-521 (SHOULD) PEM
// PKCS#8 client identity loads on the gRPC transport. The SDK builds the
// channel's OpenSSL secure context (§6.2) at construction, so a key OpenSSL
// could not use would throw here rather than at the handshake. Real material
// is needed for that, so it is generated at run time (as in
// test/node/mtls.test.ts) and never committed.
describe('AuthzGrpcClient with an ECDSA client identity (§34.15 (d))', () => {
  it.each(['P-384', 'P-521'])('loads a %s PKCS#8 key and certificate', (curve) => {
    const dir = mkdtempSync(join(tmpdir(), `axiam-grpc-${curve}-`));
    try {
      execFileSync(
        'openssl',
        ['req', '-x509', '-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${curve}`, '-nodes',
          '-keyout', 'client.key', '-out', 'client.crt', '-days', '2', '-subj', '/CN=axiam-device-1'],
        { cwd: dir, stdio: 'pipe' },
      );
      const clientKey = readFileSync(join(dir, 'client.key'), 'utf8');
      const clientCert = readFileSync(join(dir, 'client.crt'), 'utf8');
      expect(clientKey).toContain('-----BEGIN PRIVATE KEY-----');
      const spy = vi.spyOn(grpc.ChannelCredentials, 'createFromSecureContext');
      const client = new AuthzGrpcClient(buildSession(), {
        baseUrl: BASE_URL,
        customCa: clientCert,
        clientCert,
        clientKey,
      });
      expect(spy).toHaveBeenCalledTimes(1);
      expect((spy.mock.results[0]!.value as grpc.ChannelCredentials)._isSecure()).toBe(true);
      client.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
