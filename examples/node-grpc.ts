// Node gRPC example — checkAccess over AuthorizationService (SC#2 Node
// half, D-10/D-13).
//
// Illustrative/compilable: constructs the Node persona session and an
// AuthzGrpcClient reusing it, then calls checkAccess over gRPC. The
// underlying channel is constructed once and reused (D-10 — never
// reconstructed per-call); UNAUTHENTICATED responses transparently share
// the single-flight refresh guard with the REST persona (D-13).
//
// The backend signs itself in as a SERVICE ACCOUNT over mutual TLS (§6.1). The
// gRPC transport sends an adopted bearer (device login, or
// `loginClientCredentials({ adoptAsCredential: true })`) or a cookie session,
// and fails a call locally when there is none. The service account needs a
// certificate bound to it (see device-mtls-provisioning.ts) and, because the
// checks name another subject, a role granting `authz:check_as`.
//
// Run: `npx tsx examples/node-grpc.ts` against a reachable AXIAM server with
// AXIAM_TENANT_ID, AXIAM_CLIENT_CERT and AXIAM_CLIENT_KEY (PEM file paths),
// AXIAM_SUBJECT_ID and AXIAM_RESOURCE_ID set; the compile check
// (`tsc --noEmit -p examples/tsconfig.json`) is the SC#4 gate here.

import { readFileSync } from 'node:fs';
import { AuthzGrpcClient, createNodeSession } from 'axiam-sdk/grpc';
import { AxiamClient } from 'axiam-sdk/rest';

const baseUrl = process.env.AXIAM_BASE_URL ?? 'https://localhost:8443';

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

async function main(): Promise<void> {
  const tenantId = env('AXIAM_TENANT_ID');
  // `preferStrongestKex` (CONTRACT.md §6.2) offers SecP384r1MLKEM1024 first; the
  // gRPC channel built from this session inherits it. Off by default: it costs a
  // larger first flight or one more round trip.
  const preferStrongestKex = process.env.AXIAM_PREFER_STRONGEST_KEX === 'true';
  const session = createNodeSession({
    baseUrl,
    tenantId,
    preferStrongestKex,
    clientCert: readFileSync(env('AXIAM_CLIENT_CERT'), 'utf8'),
    clientKey: readFileSync(env('AXIAM_CLIENT_KEY'), 'utf8'),
  });

  // Exchanges the certificate for a token that every transport of this session
  // then sends. It throws when refused, so no check is made without a
  // credential. There is no refresh token: call it again after an AuthError.
  await new AxiamClient({ baseUrl, tenantId }, session).authenticateDevice();

  const grpcClient = new AuthzGrpcClient(session, { baseUrl });
  const check = { tenantId, subjectId: env('AXIAM_SUBJECT_ID'), resourceId: env('AXIAM_RESOURCE_ID') };

  try {
    const decision = await grpcClient.checkAccess({ ...check, action: 'read' });
    console.log('checkAccess (gRPC):', decision);

    const batchDecisions = await grpcClient.batchCheck([
      { ...check, action: 'read' },
      { ...check, action: 'write' },
    ]);
    console.log('batchCheck (gRPC):', batchDecisions);
  } finally {
    grpcClient.close();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
