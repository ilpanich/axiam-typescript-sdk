#!/usr/bin/env node
// Checks the package as a consumer gets it (`npm run check-package`, after a build).
//
// Packs the package, unpacks it into a scratch project beside its declared dependencies and
// peers, and checks every key of its `exports` map:
//
//  - `require` and `import` give the same names, and at least one;
//  - a class exported by two entries is one class, or two, in both formats alike;
//  - a client works through `require`, and its error is an `instanceof` the error class;
//  - strict TypeScript finds real types for each of those names, from a `.mts`, a `.cts` and a
//    bundler project.
//
// The dependencies are links into this repository's node_modules, only those package.json
// declares: no download, and an undeclared import fails.
//
//   node scripts/check-package.mjs [package.tgz]

import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
/** Types a TypeScript consumer of these peers installs beside them. */
const CONSUMER_TYPES = ['@types/node', '@types/express'];

const failures = [];
const fail = (message) => failures.push(message);

const work = mkdtempSync(join(tmpdir(), 'check-package-'));
try {
  await check();
} finally {
  rmSync(work, { recursive: true, force: true });
}
if (failures.length > 0) {
  for (const message of failures) console.error(`FAIL: ${message}`);
  process.exit(1);
}
console.log('OK: every entry works through require and import, with types');

function install() {
  let tarball = process.argv[2] && resolve(process.argv[2]);
  if (!tarball) {
    execFileSync('npm', ['pack', '--silent', '--ignore-scripts', '--pack-destination', work], { cwd: ROOT });
    const { name, version } = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
    tarball = join(work, `${name}-${version}.tgz`);
  }
  const target = join(work, 'node_modules', 'axiam-sdk');
  mkdirSync(target, { recursive: true });
  execFileSync('tar', ['-xzf', tarball, '-C', target, '--strip-components=1']);

  const pkg = JSON.parse(readFileSync(join(target, 'package.json'), 'utf8'));
  const declared = Object.keys({ ...pkg.dependencies, ...pkg.peerDependencies });
  for (const name of [...declared, ...CONSUMER_TYPES]) {
    const source = join(ROOT, 'node_modules', name);
    if (!existsSync(source)) {
      if (pkg.peerDependenciesMeta?.[name]?.optional) continue;
      throw new Error(`${name} is not in node_modules: run npm ci`);
    }
    const link = join(work, 'node_modules', name);
    mkdirSync(dirname(link), { recursive: true });
    symlinkSync(source, link, 'dir');
  }
  return pkg;
}

async function check() {
  const pkg = install();
  writeFileSync(join(work, 'package.json'), '{"private":true}\n');
  writeFileSync(join(work, 'load.mjs'), 'export default (name) => import(name);\n');
  const { default: load } = await import(pathToFileURL(join(work, 'load.mjs')).href);
  const require = createRequire(join(work, 'load.cjs'));

  const entries = [];
  for (const key of Object.keys(pkg.exports)) {
    if (key === './package.json') continue;
    const id = `axiam-sdk${key.slice(1)}`;
    const esm = await load(id).catch((error) => {
      fail(`${id}: import: ${firstLine(error)}`);
      return {};
    });
    let cjs = {};
    try {
      cjs = require(id);
    } catch (error) {
      fail(`${id}: require: ${firstLine(error)}`);
    }
    const names = namesOf(esm);
    const missing = difference(names, namesOf(cjs));
    const extra = difference(namesOf(cjs), names);
    if (names.length === 0) fail(`${id}: import gives no names`);
    if (missing.length > 0 || extra.length > 0) {
      fail(`${id}: require lacks ${missing.length} of ${names.length} names and has ${extra.length} others`);
    }
    entries.push({ id, cjs, esm, names });
  }

  compareClasses(entries);
  await runClient(require).catch((error) => fail(`a client through require: ${firstLine(error)}`));
  checkTypes(entries);
}

function firstLine(error) {
  return String(error?.message ?? error).split('\n')[0];
}

function namesOf(module) {
  return Object.keys(module).filter((name) => name !== 'default' && name !== 'module.exports').sort();
}

function difference(left, right) {
  return left.filter((name) => !right.includes(name));
}

/** Each entry is bundled by itself, so a class may exist once per entry. Both formats must agree. */
function compareClasses(entries) {
  const copies = new Set();
  for (const [index, a] of entries.entries()) {
    for (const b of entries.slice(index + 1)) {
      for (const name of a.names.filter((shared) => b.names.includes(shared))) {
        if (!/^class\b/.test(String(a.esm[name]))) continue;
        if (!(name in a.cjs) || !(name in b.cjs)) continue; // reported above
        const oneInEsm = a.esm[name] === b.esm[name];
        if (oneInEsm !== (a.cjs[name] === b.cjs[name])) {
          fail(`${name} of ${a.id} and ${b.id}: one class in one format and two in the other`);
        }
        if (!oneInEsm) copies.add(name);
      }
    }
  }
  if (copies.size > 0) {
    console.log(`note: a separate class in each entry, in both formats: ${[...copies].sort().join(', ')}`);
  }
}

async function runClient(require) {
  const server = createServer((_request, response) => {
    response.writeHead(401, { 'content-type': 'application/json' });
    response.end('{"error":"authentication_failed","message":"no"}');
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  try {
    const options = { baseUrl: `http://127.0.0.1:${server.address().port}`, orgSlug: 'acme', tenantSlug: 'main' };
    const main = require('axiam-sdk');
    const node = require('axiam-sdk/node');
    const clients = [
      ['axiam-sdk', new main.AxiamClient(options), main],
      ['axiam-sdk/node', node.createNodeClient(options), node],
    ];
    for (const [id, client, entry] of clients) {
      const error = await client.login('ada@example.com', 'not-a-password').then(
        () => undefined,
        (reason) => reason,
      );
      if (error?.name !== 'AuthError') fail(`${id}: a 401 through require gave ${error?.name}: ${error?.message}`);
      else if (entry.AuthError && !(error instanceof entry.AuthError)) {
        fail(`${id}: its error is not an instanceof its own AuthError`);
      }
      if (id !== 'axiam-sdk') {
        console.log(`note: an error of ${id} instanceof AuthError of axiam-sdk: ${error instanceof main.AuthError}`);
      }
    }
  } finally {
    server.close();
  }
}

function checkTypes(entries) {
  const source = [
    ...entries.map(({ id }, index) => `import * as m${index} from '${id}';`),
    'type IsAny<T> = 0 extends 1 & T ? true : false;',
    ...entries.flatMap(({ names }, index) => [
      `const any${index}: IsAny<typeof m${index}> = false;`,
      `export const used${index} = [any${index}, ${names.map((name) => `m${index}.${name}`).join(', ')}];`,
    ]),
    '',
  ].join('\n');
  const consumers = [
    ['consumer.mts', 'nodenext', 'nodenext'],
    ['consumer.cts', 'nodenext', 'nodenext'],
    ['consumer.ts', 'esnext', 'bundler'],
  ];
  for (const [file, module, moduleResolution] of consumers) {
    writeFileSync(join(work, file), source);
    const config = `tsconfig.${file}.json`;
    writeFileSync(join(work, config), JSON.stringify({
      compilerOptions: {
        strict: true, noEmit: true, target: 'es2022', lib: ['es2022', 'dom'], types: ['node'],
        module, moduleResolution, skipLibCheck: true,
      },
      files: [file],
    }));
    const tsc = spawnSync(
      process.execPath,
      [join(ROOT, 'node_modules/typescript/bin/tsc'), '--pretty', 'false', '-p', config],
      { cwd: work, encoding: 'utf8' },
    );
    if (tsc.status !== 0) {
      const lines = tsc.stdout.trim().split('\n');
      fail(`${file} (${moduleResolution}): ${lines.length} lines from tsc\n  ${lines.slice(0, 8).join('\n  ')}`);
    }
  }
}
