// The cases of check-package.mjs that need something outside the package: a gRPC server, and the
// optional peer `@axiam/opaque-wasm`.

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as grpc from '@grpc/grpc-js';
import { loadSync } from '@grpc/proto-loader';

const NIL = '00000000-0000-4000-8000-000000000000';

/**
 * A check against a grpc-js server of the descriptors in `proto/`, which shares no code with the
 * package's own codec.
 *
 * @param {(entry: string) => Promise<Record<string, any>>} load
 */
export async function grpcCases(load) {
  const proto = fileURLToPath(new URL('../proto/axiam/v1/authorization.proto', import.meta.url));
  const { axiam } = grpc.loadPackageDefinition(loadSync(proto, { keepCase: true }));
  const server = new grpc.Server();
  server.addService(axiam.v1.AuthorizationService.service, {
    CheckAccess: ({ request }, callback) =>
      callback(null, { allowed: request.action === 'read' && request.scope === 'admin', reason_code: request.resource_id }),
  });
  const port = await new Promise((done, failed) =>
    server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (error, bound) => (error ? failed(error) : done(bound))),
  );
  const warn = console.warn;
  console.warn = () => {}; // the plaintext channel says so
  try {
    const sdk = await load('axiam-sdk/grpc');
    const baseUrl = `http://127.0.0.1:${port}`;
    const session = sdk.createNodeSession({ baseUrl, tenantSlug: 'acme' });
    session.clientAccessToken = { expose: () => 'token' }; // a call without a token is not sent
    const client = new sdk.AuthzGrpcClient(session, { baseUrl, allowInsecure: true });
    try {
      const decision = await client.checkAccess({ tenantId: NIL, subjectId: NIL, action: 'read', resourceId: NIL, scope: 'admin' });
      return [{ got: JSON.stringify(decision), want: JSON.stringify({ allowed: true, reasonCode: NIL }) }];
    } finally {
      client.close();
    }
  } finally {
    console.warn = warn;
    server.forceShutdown();
  }
}

/** `opaqueAvailable()` of both formats, each in a process of its own: the loader keeps its result. */
export function opaqueCases(cwd, want) {
  const body = 'opaqueAvailable().then((available) => console.log(available))';
  return [
    ['module', `import { opaqueAvailable } from 'axiam-sdk'; ${body}`],
    ['commonjs', `const { opaqueAvailable } = require('axiam-sdk'); ${body}`],
  ].map(([type, code]) => {
    const { stdout, stderr } = spawnSync(process.execPath, [`--input-type=${type}`, '-e', code], { cwd, encoding: 'utf8' });
    return { got: `${type}: ${stdout.trim() || stderr}`, want: `${type}: ${want}` };
  });
}
