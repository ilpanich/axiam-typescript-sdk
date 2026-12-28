import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'rest/index': 'src/rest/index.ts',
    'browser/index': 'src/browser/index.ts',
    'node/index': 'src/node/index.ts',
    'grpc/index': 'src/grpc/index.ts',
    'amqp/index': 'src/amqp/index.ts',
    'middleware/index': 'src/middleware/index.ts',
    'nestjs/index': 'src/nestjs/index.ts',
  },
  format: ['esm', 'cjs'],
  // The names the `exports` map of package.json points at. The package is
  // `type: module`, so Node reads a `.js` file as ESM whatever is in it: the
  // CommonJS build must be `.cjs`. The declarations keep tsup's own names,
  // `.d.ts` for ESM and `.d.cts` for CommonJS. `npm run check-package` tests
  // every entry of the packed package.
  outExtension({ format }) {
    return { js: format === 'cjs' ? '.cjs' : '.mjs' };
  },
  dts: true,
  sourcemap: true,
  clean: true,
  // splitting: false is load-bearing (RESEARCH Pitfall 2) — without it tsup's
  // own chunk-splitting can hoist shared code across entries into a common
  // chunk that the /rest bundle would then import, defeating SC#1.
  splitting: false,
  treeshake: true,
  external: [
    '@grpc/grpc-js',
    'amqplib',
    'axios',
    'jose',
    'tough-cookie',
    // The Node persona builds its jar-aware agents from this package directly
    // (see src/node/cookieJar.ts) instead of going through
    // axios-cookiejar-support's wrapper, whose interceptor rejects any
    // externally-supplied http(s).Agent and so made customCa/clientCert
    // unusable under createNodeClient.
    'http-cookie-agent',
    'express',
    'fastify',
    '@nestjs/common',
    '@nestjs/core',
  ],
});
