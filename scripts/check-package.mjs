#!/usr/bin/env node
// Checks the package as a consumer gets it (`npm run check-package`, after a build).
//
// Packs the package, unpacks it into a scratch project beside its declared dependencies and
// peers, and checks every key of its `exports` map:
//
//  - `require` and `import` give the same names, and at least one;
//  - clients, errors and `Sensitive` values of one entry work with the others, `instanceof`
//    included (check-package-entries.mjs);
//  - the gRPC client speaks protobuf to a server of the .proto files, and OPAQUE is available
//    exactly when `@axiam/opaque-wasm` is installed (check-package-runtime.mjs);
//  - strict TypeScript finds real types for each of those names, from a `.mts`, a `.cts` and a
//    bundler project.
//
// The dependencies are links into this repository's node_modules, only those package.json
// declares: no download, and an undeclared import fails.
//
//   node scripts/check-package.mjs [package.tgz]

import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { crossEntryCases } from './check-package-entries.mjs';
import { grpcCases, opaqueCases } from './check-package-runtime.mjs';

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

  await checkCrossEntries(load, require);
  await checkRuntime(load, require);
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

/** The cases of check-package-entries.mjs, with the entries that meet from one format and from both. */
async function checkCrossEntries(load, require) {
  const viaRequire = async (id) => require(id);
  for (const [formats, clients, guards] of [
    ['import', load, load],
    ['require', viaRequire, viaRequire],
    ['import and require', load, viaRequire],
    ['require and import', viaRequire, load],
  ]) {
    try {
      const cases = await crossEntryCases(clients, guards);
      const wrong = cases.filter(({ got, want }) => got !== want);
      for (const { name, got, want } of wrong) fail(`${formats}: ${name}\n  got  ${got}\n  want ${want}`);
      console.log(`${formats}: ${cases.length - wrong.length} of ${cases.length} cross-entry cases`);
    } catch (error) {
      fail(`${formats}: ${firstLine(error)}`);
    }
  }
}

/** The cases of check-package-runtime.mjs. The last one removes the optional peer from the project. */
async function checkRuntime(load, require) {
  const peer = join(work, 'node_modules', '@axiam', 'opaque-wasm');
  for (const [name, run] of [
    ['gRPC through import', () => grpcCases(load)],
    ['gRPC through require', () => grpcCases(async (id) => require(id))],
    ['OPAQUE, peer installed', () => opaqueCases(work, true)],
    ['OPAQUE, no peer', () => (rmSync(peer), opaqueCases(work, false))],
  ]) {
    try {
      for (const { got, want } of await run()) {
        if (got !== want) fail(`${name}\n  got  ${got}\n  want ${want}`);
        else console.log(`${name}: ${got}`);
      }
    } catch (error) {
      fail(`${name}: ${firstLine(error)}`);
    }
  }
}

function checkTypes(entries) {
  const source = [
    ...entries.map(({ id }, index) => `import * as m${index} from '${id}';`),
    'type IsAny<T> = 0 extends 1 & T ? true : false;',
    ...entries.flatMap(({ names }, index) => [
      `const any${index}: IsAny<typeof m${index}> = false;`,
      ...names.map((name) => `export const any${index}_${name}: IsAny<typeof m${index}.${name}> = false;`),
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
