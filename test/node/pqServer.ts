// Local TLS servers for the CONTRACT.md §6.2 handshake tests, and the
// single-version servers of the §6.3 TLS 1.3 floor tests.
//
// A server accepts exactly one key-exchange group: `hybrid` (X25519MLKEM768)
// or `x25519`. It speaks HTTP/1.1 and h2 (so it answers REST and gRPC alike;
// a gRPC request gets grpc-status 12) and counts completed TLS handshakes and
// requests, which is what the tests assert on — not on any library's error
// text. An AMQP client's protocol header is not HTTP, so for AMQP only the
// handshake count says anything.
//
// Node's own TLS serves both groups when its OpenSSL is >= 3.5. Below that it
// cannot serve the hybrid group, and a small Go (>= 1.24) program does it
// instead (testdata/pq-tls-server.go; `AXIAM_PQ_TEST_SERVER=go` forces it). With neither, `startPqServer` returns
// `undefined` and the caller skips the hybrid-server part with a message.
//
// The PKI is generated at run time with `openssl` into a temp dir; nothing is
// committed.

import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createSecureServer, type Http2SecureServer } from 'node:http2';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSecureContext, type SecureVersion } from 'node:tls';
import { fileURLToPath } from 'node:url';

export type ServerGroup = 'hybrid' | 'p256hybrid' | 'p384hybrid' | 'x25519';

export interface Pki {
  dir: string;
  caCert: string;
  certPath: string;
  keyPath: string;
  cleanup(): void;
}

export interface PqServer {
  port: number;
  /** Who is serving: Node's own TLS or the Go helper. */
  impl: 'node' | 'go';
  handshakes(): number;
  requests(): number;
  close(): Promise<void>;
}

/**
 * A CA plus a server certificate signed by it (P-256 keys: quick to generate).
 * The certificate names `san` (default: 127.0.0.1 and localhost).
 */
export function generatePki(san = 'IP:127.0.0.1,DNS:localhost'): Pki {
  const dir = mkdtempSync(join(tmpdir(), 'axiam-pq-'));
  const run = (args: string[]): void => {
    execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  };
  run(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key',
    '-out', 'ca.crt', '-days', '2', '-subj', '/CN=AXIAM PQ Test CA']);
  run(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'server.key',
    '-out', 'server.csr', '-subj', '/CN=127.0.0.1', '-addext', `subjectAltName=${san}`]);
  run(['x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial',
    '-out', 'server.crt', '-days', '2', '-copy_extensions', 'copyall']);
  return {
    dir,
    caCert: readFileSync(join(dir, 'ca.crt'), 'utf8'),
    certPath: join(dir, 'server.crt'),
    keyPath: join(dir, 'server.key'),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

/** The groups by their OpenSSL names, which for the hybrids are the `NamedGroup` names of §6.2. */
export const NODE_GROUP: Record<ServerGroup, string> = {
  hybrid: 'X25519MLKEM768',
  p256hybrid: 'SecP256r1MLKEM768',
  p384hybrid: 'SecP384r1MLKEM1024',
  x25519: 'X25519',
};

/** Whether Node's own OpenSSL can serve `group` alone. */
export function nodeCanServe(group: ServerGroup): boolean {
  try {
    createSecureContext({ ecdhCurve: NODE_GROUP[group] });
    return true;
  } catch {
    return false;
  }
}

function startNodeServer(group: ServerGroup, pki: Pki): Promise<PqServer> {
  return startNodeTlsServer(pki, { minVersion: 'TLSv1.3', ecdhCurve: NODE_GROUP[group] });
}

/**
 * A server speaking exactly one TLS protocol version, for the CONTRACT.md §6.3
 * floor tests: `TLSv1.2` stands in for a TLS 1.2-only terminator.
 */
export function startVersionServer(version: 'TLSv1.2' | 'TLSv1.3', pki: Pki): Promise<PqServer> {
  return startNodeTlsServer(pki, { minVersion: version, maxVersion: version });
}

async function startNodeTlsServer(
  pki: Pki,
  tlsOptions: { minVersion: SecureVersion; maxVersion?: SecureVersion; ecdhCurve?: string },
): Promise<PqServer> {
  let handshakes = 0;
  let requests = 0;
  const server: Http2SecureServer = createSecureServer(
    {
      key: readFileSync(pki.keyPath),
      cert: readFileSync(pki.certPath),
      allowHTTP1: true,
      ...tlsOptions,
    },
    (req, res) => {
      requests += 1;
      if (String(req.headers['content-type'] ?? '').startsWith('application/grpc')) {
        res.writeHead(200, { 'content-type': 'application/grpc' });
        res.addTrailers({ 'grpc-status': '12', 'grpc-message': 'unimplemented' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    },
  );
  server.on('secureConnection', () => {
    handshakes += 1;
  });
  // A failed handshake or a non-HTTP client (AMQP) must not take the test process down.
  server.on('tlsClientError', () => undefined);
  server.on('sessionError', () => undefined);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const sockets = new Set<import('node:net').Socket>();
  server.on('connection', (s: import('node:net').Socket) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  return {
    port: (server.address() as AddressInfo).port,
    impl: 'node',
    handshakes: () => handshakes,
    requests: () => requests,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

/** Go >= 1.24 on PATH (it has crypto/tls X25519MLKEM768), or false. */
export function goAvailable(): boolean {
  try {
    const v = execFileSync('go', ['env', 'GOVERSION'], { stdio: 'pipe' }).toString().trim();
    const m = /^go(\d+)\.(\d+)/.exec(v);
    return m !== null && (Number(m[1]) > 1 || Number(m[2]) >= 24);
  } catch {
    return false;
  }
}

async function startGoServer(group: ServerGroup, pki: Pki): Promise<PqServer> {
  const source = fileURLToPath(new URL('./testdata/pq-tls-server.go', import.meta.url));
  const binary = join(pki.dir, `pq-tls-server-${group}`);
  execFileSync('go', ['build', '-o', binary, source], { stdio: 'pipe' });
  const child: ChildProcess = spawn(binary, [group, pki.certPath, pki.keyPath], { stdio: ['ignore', 'pipe', 'pipe'] });
  let handshakes = 0;
  let requests = 0;
  const port = await new Promise<number>((resolve, reject) => {
    let buffered = '';
    child.once('error', reject);
    child.once('exit', (code) => reject(new Error(`Go TLS server exited early (${code})`)));
    child.stdout!.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8');
      let nl: number;
      while ((nl = buffered.indexOf('\n')) >= 0) {
        const line = buffered.slice(0, nl).trim();
        buffered = buffered.slice(nl + 1);
        if (line.startsWith('port ')) resolve(Number(line.slice(5)));
        else if (line === 'handshake') handshakes += 1;
        else if (line === 'request') requests += 1;
      }
    });
  });
  child.removeAllListeners('exit');
  return {
    port,
    impl: 'go',
    handshakes: () => handshakes,
    requests: () => requests,
    close: () =>
      new Promise<void>((resolve) => {
        if (child.exitCode !== null) {
          resolve();
          return;
        }
        child.once('exit', () => resolve());
        child.kill();
      }),
  };
}

/**
 * A server accepting only `group`: Node's own where its OpenSSL can, else the
 * Go helper, else `undefined` (no way to stand one up in this environment).
 */
export async function startPqServer(group: ServerGroup, pki: Pki): Promise<PqServer | undefined> {
  // AXIAM_PQ_TEST_SERVER=go forces the Go helper, to exercise it where Node could serve too.
  if (process.env.AXIAM_PQ_TEST_SERVER !== 'go' && nodeCanServe(group)) return startNodeServer(group, pki);
  // The Go helper serves the two groups of §6.2 tests 1 and 2 only.
  if ((group === 'hybrid' || group === 'x25519') && goAvailable()) return startGoServer(group, pki);
  return undefined;
}

/** Wait until `predicate` holds or `ms` elapse (server-side counters lag the client by an event-loop turn). */
export async function eventually(predicate: () => boolean, ms = 2000): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) return false;
    await new Promise((r) => setTimeout(r, 20));
  }
  return true;
}
