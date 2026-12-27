/**
 * OPAQUE (RFC 9807) — the protocol half.
 *
 * This file contains **no cryptography**. Its predecessor, `core/srp.ts`, was
 * 419 lines of modular exponentiation, `PAD()` and SHA-256 transcript hashing,
 * because SRP is arithmetic every language can express and so every AXIAM
 * client wrote its own. OPAQUE is not — it needs an oblivious PRF,
 * `hash_to_curve`, `expand_message_xmd`, an envelope construction and a
 * three-message AKE — so CONTRACT.md §23.1 forbids an SDK from implementing
 * it, and this module is a loader around the one implementation the server and
 * every other SDK also use.
 *
 * # Loading
 *
 * `@axiam/opaque-wasm` is an **optional peer dependency**, resolved at runtime.
 * An installation that never touches the OPAQUE path should not be made to
 * carry a WebAssembly module, and a checkout without it must still build. When
 * it is absent or does not start, {@link opaqueAvailable} reports `false` and callers fall back
 * to password login — the posture §23.1 requires of an SDK whose native
 * artifact failed to load, and the reason it must *report* rather than throw at
 * login time.
 */

import { entryClass } from './entryClass.js';
import { NetworkError } from './errors.js';

type OpaqueModule = typeof import('@axiam/opaque-wasm');

/** The module, or why there is none: `cause` is set when the package is installed and did not start. */
type Loaded = { mod: OpaqueModule } | { mod: null; cause?: unknown };

let modulePromise: Promise<Loaded> | null = null;

/**
 * The package specifier, held in a variable so bundlers do not try to resolve
 * it statically.
 *
 * This is the mechanism behind the graceful degradation above: a static
 * `import('@axiam/opaque-wasm')` is a hard resolution failure in an
 * installation that skipped the optional peer, which would make the whole SDK
 * unloadable for consumers who never wanted OPAQUE.
 */
const WASM_PACKAGE = '@axiam/opaque-wasm';

/** The one runtime import: for the package and, in Node, for the built-ins a browser bundle must not name. */
const importByName = (name: string): Promise<unknown> => import(/* @vite-ignore */ name);
let importPackage = importByName;

/** Node itself. Bun and Deno have `process.versions.node` too, and load the module as a browser does. */
function isNode(): boolean {
  const versions = (globalThis as { process?: { versions?: Record<string, string | undefined> } }).process?.versions;
  return versions?.node !== undefined && versions.bun === undefined && versions.deno === undefined;
}

/** The package's `.wasm` file. Its own loader would `fetch` the `file:` URL, which Node refuses. */
async function readWasm(): Promise<Uint8Array> {
  const { createRequire } = (await importByName('node:module')) as typeof import('node:module');
  const { readFile } = (await importByName('node:fs/promises')) as typeof import('node:fs/promises');
  const { dirname, join } = (await importByName('node:path')) as typeof import('node:path');
  // The CommonJS build has `__filename` and no `import.meta.url`, the ES module build the reverse.
  const here = typeof __filename === 'string' ? __filename : import.meta.url;
  return readFile(join(dirname(createRequire(here).resolve(WASM_PACKAGE)), 'axiam_opaque_bg.wasm'));
}

/** Whether a failed `import()` of the package means that it is not there. A browser's error has no code. */
function isMissing(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND' || !isNode();
}

/**
 * Load the WASM module once per process.
 *
 * Memoized on the *promise*, not the result, so two concurrent logins do not
 * instantiate the module twice. A failure is memoized too: retrying a package
 * that is not installed on every login would be a per-request cost for a file
 * that is not going to appear.
 */
async function loadModule(): Promise<Loaded> {
  modulePromise ??= (async () => {
    let mod: OpaqueModule;
    try {
      mod = (await importPackage(WASM_PACKAGE)) as OpaqueModule;
    } catch (error) {
      return isMissing(error) ? { mod: null } : { mod: null, cause: error };
    }
    try {
      await (isNode() ? mod.default({ module_or_path: await readWasm() }) : mod.default());
      return { mod };
    } catch (error) {
      return { mod: null, cause: error };
    }
  })();
  return modulePromise;
}

/** Reset the memoized module. Test-only. */
export function __resetOpaqueModuleForTests(): void {
  modulePromise = null;
  importPackage = importByName;
}

/** Replace the import of the package, keeping the loader around it. Test-only. */
export function __setOpaqueImportForTests(load: typeof importByName): void {
  importPackage = load;
}

/**
 * Inject a module, bypassing the loader. Test-only.
 *
 * Exists because the dynamic specifier above is deliberately unresolvable at
 * build time, which also puts it out of reach of `vi.mock`.
 */
export function __setOpaqueModuleForTests(mod: unknown): void {
  modulePromise = Promise.resolve({ mod: mod as OpaqueModule });
}

/**
 * Whether this installation can perform OPAQUE at all (CONTRACT §23.2).
 *
 * Reports rather than throws, so a caller can decide to use the password path
 * before attempting a login rather than discovering it mid-exchange.
 */
export async function opaqueAvailable(): Promise<boolean> {
  const { mod } = await loadModule();
  return mod !== null && mod.opaqueAvailable();
}

/**
 * The key-stretching fields a `register/start` or `login/start` response
 * carries.
 *
 * Flat and optional, matching the wire format: the fields that do not apply to
 * the named function are **absent, not zero**. Reading an absent field as `0`
 * would stretch with the wrong cost and fail against a record that is
 * perfectly good — CONTRACT §23.4 rule 5.
 */
export interface OpaqueKsfFields {
  ksf: string;
  memory_kib?: number;
  iterations?: number;
  parallelism?: number;
  log_n?: number;
  r?: number;
  p?: number;
}

/** Accepted cost bands, matching `axiam_opaque::AxiamKsf` (§23.4 rule 4). */
const BOUNDS = {
  memory_kib: [8192, 1_048_576],
  iterations: [1, 10],
  parallelism: [1, 16],
  log_n: [14, 20],
  r: [1, 16],
  p: [1, 16],
} as const;

function requireInBand(name: keyof typeof BOUNDS, value: number | undefined, ksf: string): number {
  if (value === undefined) {
    throw new NetworkError(`OPAQUE: the server named ksf \`${ksf}\` without \`${name}\``);
  }
  const [min, max] = BOUNDS[name];
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new NetworkError(
      `OPAQUE: the server named ${name}=${value} for \`${ksf}\`, outside the accepted ${min}..${max}`,
    );
  }
  return value;
}

/**
 * Build the stretching function from what the **server** named.
 *
 * Never from local defaults, and never cached across exchanges: a credential
 * enrolled under one cost keeps working after a tenant raises its policy, so a
 * client that guessed would derive a different randomized password and fail
 * against a record that is perfectly good (§23.4 rule 2).
 *
 * An unrecognised function is refused, never substituted — substituting
 * produces a well-formed randomized password that no AXIAM server agrees with,
 * surfacing to the user as a wrong password (§23.4 rule 3). The refusal is a
 * `NetworkError`, deliberately not an `AuthError`, so it cannot be mistaken for
 * bad credentials.
 */
function buildKsf(mod: OpaqueModule, fields: OpaqueKsfFields) {
  switch (fields.ksf) {
    case 'argon2id':
      return mod.OpaqueKsf.argon2id(
        requireInBand('memory_kib', fields.memory_kib, fields.ksf),
        requireInBand('iterations', fields.iterations, fields.ksf),
        requireInBand('parallelism', fields.parallelism, fields.ksf),
      );
    case 'scrypt':
      return mod.OpaqueKsf.scrypt(
        requireInBand('log_n', fields.log_n, fields.ksf),
        requireInBand('r', fields.r, fields.ksf),
        requireInBand('p', fields.p, fields.ksf),
      );
    default:
      throw new NetworkError(
        `OPAQUE: this SDK cannot perform the key-stretching function the server named (\`${fields.ksf}\`)`,
      );
  }
}

/**
 * Raised when `@axiam/opaque-wasm` is not installed, or did not start.
 *
 * `cause` tells the two apart: it is the loader's error when the package is
 * installed and could not be loaded, and `undefined` when it is not installed.
 *
 * A `NetworkError` subclass on purpose: §2 puts "this client cannot do the
 * thing" in the network/configuration bucket, never the credential one, so a
 * caller catching `NetworkError` falls back to password login without a special
 * case — while a caller that wants to tell "not installed" from "tenant has it
 * disabled" still can.
 */
export class OpaqueUnavailableError extends NetworkError {
  constructor(cause?: unknown) {
    super(
      cause === undefined
        ? 'OPAQUE is not available: install the optional peer dependency `@axiam/opaque-wasm`'
        : 'OPAQUE is not available: `@axiam/opaque-wasm` is installed but could not be loaded, see `cause`',
      cause,
    );
    this.name = 'OpaqueUnavailableError';
    // Re-set AFTER `super`, which pins the prototype to `NetworkError.prototype`
    // to survive transpilation to ES5. That is correct for `NetworkError` and
    // wrong for anything extending it: without this line
    // `err instanceof OpaqueUnavailableError` is false for an error that
    // demonstrably is one, and the distinction this class exists to draw
    // silently disappears.
    Object.setPrototypeOf(this, OpaqueUnavailableError.prototype);
  }
}
entryClass(OpaqueUnavailableError, 'OpaqueUnavailableError');

async function requireModule(): Promise<OpaqueModule> {
  const loaded = await loadModule();
  if (loaded.mod === null) throw new OpaqueUnavailableError(loaded.cause);
  return loaded.mod;
}

/** One in-flight registration. */
export interface RegistrationExchange {
  readonly request: string;
  finish(registrationResponse: string, ksf: OpaqueKsfFields): string;
}

/** Begin an enrolment. The returned `request` goes to `register/start`. */
export async function startRegistration(password: string): Promise<RegistrationExchange> {
  const mod = await requireModule();
  const state = new mod.OpaqueRegistration(password);
  return {
    request: state.request,
    finish(registrationResponse, ksfFields) {
      return state.finish(password, registrationResponse, buildKsf(mod, ksfFields)).record;
    },
  };
}

/** One in-flight login. */
export interface LoginExchange {
  readonly ke1: string;
  finish(ke2: string, ksf: OpaqueKsfFields): string;
}

/** Begin a login. The returned `ke1` goes to `login/start`. */
export async function startLogin(password: string): Promise<LoginExchange> {
  const mod = await requireModule();
  const state = new mod.OpaqueLogin(password);
  return {
    ke1: state.ke1,
    finish(ke2, ksfFields) {
      return state.finish(password, ke2, buildKsf(mod, ksfFields)).ke3;
    },
  };
}
