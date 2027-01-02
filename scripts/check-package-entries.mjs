// The cases of check-package.mjs where an object of one entry meets code of another.
//
// Every entry is bundled by itself, so `AuthError` or `Sensitive` of `axiam-sdk` and of
// `axiam-sdk/node` are separate copies. An application mixes them: a client of `/node`, a guard of
// `/middleware`, `instanceof` with a class of the main entry. Each case names what it got and what
// one copy would give.

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';

const NIL = '00000000-0000-4000-8000-000000000000';
const TENANT = '11111111-1111-4111-8111-111111111111';

/**
 * @param {(entry: string) => Promise<Record<string, any>>} forClients loads the entries that make clients and values
 * @param {(entry: string) => Promise<Record<string, any>>} forGuards loads the entries that use them
 * @returns {Promise<{ name: string, got: string, want: string }[]>}
 */
export async function crossEntryCases(forClients, forGuards) {
  const api = await startApi();
  try {
    const main = await forClients('axiam-sdk');
    const node = await forClients('axiam-sdk/node');
    const options = { baseUrl: api.url, orgSlug: 'acme', tenantId: TENANT, retryEnabled: false };
    const clients = {
      'axiam-sdk': new main.AxiamClient(options),
      'axiam-sdk/node': node.createNodeClient(options),
    };
    const guards = { middleware: await forGuards('axiam-sdk/middleware'), nestjs: await forGuards('axiam-sdk/nestjs') };
    const userMain = await forGuards('axiam-sdk');
    return [
      ...(await guardCases(clients, guards, userMain)),
      ...(await verifierCases(node, guards.middleware, api)),
      ...(await userCases(clients, userMain)),
      ...(await oidcCases(clients, node, guards.middleware, userMain, api)),
      ...(await sensitiveCases(clients, main, node, userMain, api)),
    ];
  } finally {
    api.close();
  }
}

/** A stand-in for the server. `answer` is what a check, a login or a token request gets. */
async function startApi() {
  const api = { answer: { status: 200, body: {} }, last: '' };
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      api.last = body;
      const discovery = request.url.startsWith('/.well-known/openid-configuration');
      const { status, body: answer } = discovery ? { status: 200, body: discoveryOf(api.url) } : api.answer;
      if (status === 0) return void request.socket.destroy();
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(JSON.stringify(answer));
    });
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  api.url = `http://127.0.0.1:${server.address().port}`;
  api.close = () => {
    server.closeAllConnections();
    server.close();
  };
  current = api;
  return api;
}

let current;

function discoveryOf(url) {
  return {
    issuer: url,
    authorization_endpoint: `${url}/oauth2/authorize`,
    token_endpoint: `${url}/oauth2/token`,
    jwks_uri: `${url}/oauth2/jwks`,
    backchannel_authentication_endpoint: `${url}/oauth2/bc-authorize`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['EdDSA'],
  };
}

async function errorOf(call) {
  try {
    await call();
    return undefined;
  } catch (error) {
    return error;
  }
}

// --- guards -----------------------------------------------------------------

async function guardCases(clients, { middleware, nestjs }, main) {
  const frameworks = {
    express: (session) => expressRequest(middleware, session),
    fastify: (session) => fastifyRequest(middleware, session),
    nestjs: (session) => nestRequest(nestjs, session),
  };
  // Contract 1.76: the body says a fixed text; the reason goes to the helper's logger.
  const denied = (reason) => `403 authorization_denied: access denied, logged: ${reason}`;
  const unavailable = (reason) => `503 authz_unavailable: authorization service unavailable, logged: ${reason}`;
  const situations = [
    ['allowed', 200, { allowed: true }, () => 'handler reached'],
    ['a denial', 200, { allowed: false, reason: 'no grant' }, () => denied('no grant')],
    ['a 403 (AuthzError)', 403, { error: 'forbidden', message: 'not you' }, (e) => denied(e.message)],
    ['a 401 (AuthError)', 401, { error: 'authentication_failed', message: 'no' }, () => unavailable('unexpected failure')],
    ['a 400 (NetworkError)', 400, { error: 'validation_error', message: 'bad' }, (e) => unavailable(e.message)],
    ['a 500 (NetworkError)', 500, { error: 'internal', message: 'down' }, (e) => unavailable(e.message)],
    ['a dropped connection (NetworkError)', 0, {}, (e) => unavailable(e.message)],
  ];
  const cases = [];
  for (const [framework, run] of Object.entries(frameworks)) {
    for (const [entry, client] of Object.entries(clients)) {
      for (const [name, status, body, want] of situations) {
        current.answer = { status, body };
        const error = await errorOf(() => client.checkAccess({ action: 'read', resourceId: NIL, subjectId: NIL }));
        const got = await run({ authzClient: client });
        cases.push({ name: `${framework}, client of ${entry}, ${name}`, got, want: want(error) });
      }
    }
    for (const [error, want] of [
      [new main.ValidationError('check', 400, 'bad check', []), unavailable('bad check')],
      [new main.NotFoundError('check', 'no such resource'), denied('no such resource')],
      [new Error('internal detail'), unavailable('unexpected failure')],
    ]) {
      const got = await run({ authzClient: { checkAccess: () => Promise.reject(error) } });
      cases.push({ name: `${framework}, a checker that throws ${error.name}`, got, want });
    }
  }
  return cases;
}

function guardSession(extra) {
  return { jwksVerifier: {}, tenantHeaderValue: TENANT, acceptAnyTenantAudience: true, ...extra };
}

function describeAnswer(status, body) {
  return `${status} ${body.error}: ${body.message}`;
}

async function expressRequest(middleware, session) {
  const guard = middleware.requireAccess(guardSession(session), 'read', NIL, { logger: reasonLogger });
  return withReason(await expressAnswer(guard, { axiamUser: { userId: NIL, tenantId: TENANT } }));
}

async function expressAnswer(handler, request) {
  let status;
  return new Promise((done) => {
    const response = {
      setHeader() {},
      append() {},
      status(code) {
        status = code;
        return response;
      },
      json: (body) => done(describeAnswer(status, body)),
      redirect: (url) => done(`redirect ${url}`),
    };
    void handler({ method: 'GET', headers: {}, params: {}, query: {}, socket: {}, ...request }, response, (error) =>
      done(error ? `next(${error.name})` : 'handler reached'),
    );
  });
}

async function fastifyRequest(middleware, session) {
  const { default: fastify } = await import('fastify');
  const app = fastify();
  app.addHook('preHandler', async (request) => {
    request.axiamUser = { userId: NIL, tenantId: TENANT };
  });
  const hook = middleware.requireAccessHook(guardSession(session), 'read', NIL, { logger: reasonLogger });
  app.get('/', { preHandler: hook }, async () => ({ handler: true }));
  try {
    const answer = await app.inject('/');
    return answer.statusCode === 200 ? 'handler reached' : withReason(describeAnswer(answer.statusCode, answer.json()));
  } finally {
    await app.close();
  }
}

/** What the helper under test last logged as its reason. */
let loggedReason;
const reasonLogger = { debug: (_event, _message, context) => (loggedReason = context?.reason) };

/** `answer`, with the logged reason appended to a 403 or a 503. */
const withReason = (answer) => (/^(403|503) /.test(answer) ? `${answer}, logged: ${loggedReason}` : answer);

async function nestRequest(nestjs, session) {
  // One key of the decorator's metadata, read back the way Nest's Reflector does.
  const found = new Map();
  const define = Reflect.defineMetadata;
  const controller = class {
    route() {}
  };
  Reflect.defineMetadata = (key, value) => found.set(key, value);
  try {
    const route = Object.getOwnPropertyDescriptor(controller.prototype, 'route');
    nestjs.RequireAccess('read', NIL, { logger: reasonLogger })(controller.prototype, 'route', route);
  } finally {
    Reflect.defineMetadata = define;
  }
  if (found.size === 0) return 'the decorator set no metadata';
  const guard = new nestjs.AxiamGuard({ getAllAndOverride: (key) => found.get(key) }, guardSession(session));
  const request = { axiamUser: { userId: NIL, tenantId: TENANT }, params: {} };
  const context = {
    getHandler: () => controller.prototype.route,
    getClass: () => controller,
    switchToHttp: () => ({ getRequest: () => request }),
  };
  try {
    return (await guard.canActivate(context)) ? 'handler reached' : 'refused without an answer';
  } catch (error) {
    return withReason(describeAnswer(error.getStatus(), error.getResponse()));
  }
}

// --- authentication -----------------------------------------------------------

async function verifierCases(node, middleware, api) {
  const token = `${Buffer.from('{"alg":"EdDSA","typ":"at+jwt"}').toString('base64url')}.e30.AA`;
  const verifier = node.createVerifier(api.url);
  const error = await errorOf(() =>
    verifier.verifyAccessToken(token, { expectedTenantId: TENANT, acceptAnyTenantAudience: true }, {}),
  );
  let reason = '';
  const logger = { debug: (_event, _message, context) => { reason = context.reason; } };
  const session = guardSession({ jwksVerifier: verifier, logger });
  const headers = { authorization: `Bearer ${token}` };
  const got = await expressAnswer(middleware.axiamMiddleware(session), { headers });
  return [
    // Contract 1.76: the caller is told no more than that; the reason goes to the logger.
    { name: 'express, verifier of axiam-sdk/node, a refused token', got, want: '401 authentication_failed: invalid or expired token' },
    { name: 'express, verifier of axiam-sdk/node, the reason logged', got: reason, want: error.message },
  ];
}

// --- the application's own catch ------------------------------------------------

async function userCases(clients, main) {
  const situations = [
    [401, 'AuthError', ['AuthError', 'AxiamError']],
    [403, 'AuthzError', ['AuthzError', 'AxiamError']],
    [500, 'NetworkError', ['NetworkError', 'AxiamError']],
  ];
  const classes = ['AxiamError', 'AuthError', 'AuthzError', 'NetworkError', 'NotFoundError', 'ConflictError', 'ValidationError', 'OAuthProtocolError'];
  const cases = [];
  for (const [entry, client] of Object.entries(clients)) {
    for (const [status, name, want] of situations) {
      current.answer = { status, body: { error: 'refused', message: 'no' } };
      const error = await errorOf(() => client.login('ada@example.com', randomBytes(16).toString('hex')));
      const got = classes.filter((type) => error instanceof main[type]).sort().join(' ');
      cases.push({ name: `a ${name} of a client of ${entry} is an instanceof`, got, want: want.sort().join(' ') });
    }
    current.answer = { status: 404, body: { error: 'not_found', message: 'no' } };
    const missing = await errorOf(() => client.unlinkProvider(NIL, randomBytes(16).toString('hex')));
    const got = classes.filter((type) => missing instanceof main[type]).sort().join(' ');
    cases.push({ name: `a NotFoundError of a client of ${entry} is an instanceof`, got, want: 'AuthzError AxiamError NotFoundError' });
  }
  return cases;
}

// --- OIDC ---------------------------------------------------------------------

async function oidcCases(clients, node, middleware, main, api) {
  const redirectUri = 'https://app.example/callback';
  const situations = [
    ['400 invalid_grant', 400, { error: 'invalid_grant', error_description: 'gone' }, 'OAuthProtocolError', /^401 authentication_failed: invalid_grant$/],
    ['401 invalid_client', 401, { error: 'invalid_client', error_description: 'who' }, 'OAuthProtocolError', /^401 authentication_failed: invalid_client$/],
    ['500', 500, { error: 'server_error' }, 'NetworkError', /^503 /],
  ];
  const cases = [];
  for (const [entry, client] of Object.entries(clients)) {
    for (const [from, module] of [['axiam-sdk/node', node], ['axiam-sdk/middleware', middleware]]) {
      const oidc = module.createOidcClient(client.session, { clientId: 'app', clientSecret: randomBytes(16).toString('hex') });
      const configuration = await oidc.oidcDiscover();
      for (const [name, status, body, type, want] of situations) {
        const label = `OidcClient of ${from}, session of ${entry}, token endpoint ${name}`;
        api.answer = { status, body };
        const error = await errorOf(() =>
          oidc.oidcExchange({ configuration, code: 'c', codeVerifier: 'v'.repeat(43), nonce: 'n', redirectUri }),
        );
        cases.push({ name: label, got: `${error?.name} ${error instanceof main[type]}`, want: `${type} true` });

        const store = new middleware.MemoryOidcStateStore();
        const handlers = middleware.oidcLoginHandlers({ client: oidc, store, redirectUri });
        let cookie = '';
        const url = await new Promise((done) => {
          const response = { append: (_name, value) => (cookie = value.split(';')[0]), redirect: done, status: () => response, json: done };
          void handlers.login({ query: {}, headers: {} }, response, done);
        });
        const state = new URL(url).searchParams.get('state');
        const got = await expressAnswer(handlers.callback, { query: { state, code: 'c' }, headers: { cookie } });
        cases.push({ name: `login callback, ${label}`, got: want.test(got) ? 'as documented' : got, want: 'as documented' });
      }
    }
  }
  return cases;
}

// --- Sensitive ------------------------------------------------------------------

async function sensitiveCases(clients, main, node, other, api) {
  const cases = [];
  const made = { 'axiam-sdk': other.Sensitive, 'axiam-sdk/node': node.Sensitive };
  const worked = (value) => (value ? 'used' : 'not used');
  for (const [from, Sensitive] of Object.entries(made)) {
    for (const [entry, client] of Object.entries(clients)) {
      const nonce = randomBytes(16).toString('hex');
      api.answer = { status: 400, body: { error: 'validation_error', message: 'no' } };
      api.last = '';
      await client.login('ada@example.com', randomBytes(16).toString('hex')).catch(() => {});
      await errorOf(() => client.linkProviderIdToken('google', new Sensitive('t'), new Sensitive(nonce), new Sensitive('p')));
      let sent;
      try {
        sent = JSON.parse(api.last).nonce;
      } catch {
        sent = undefined;
      }
      cases.push({ name: `Sensitive of ${from} as the nonce of a link by a client of ${entry}`, got: worked(sent === nonce), want: 'used' });
    }

    const pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
    const refused = await errorOf(() => node.CibaRequestSigner.create('EdDSA', new Sensitive(pem)));
    cases.push({ name: `Sensitive of ${from} as the key of CibaRequestSigner`, got: worked(!refused), want: 'used' });

    const oidc = node.createOidcClient(clients['axiam-sdk/node'].session, { clientId: 'app', clientSecret: randomBytes(16).toString('hex') });
    const bearer = randomBytes(16).toString('hex');
    api.answer = { status: 200, body: { auth_req_id: 'r', expires_in: 60, interval: 5 } };
    const initiate = await errorOf(() =>
      oidc.cibaInitiate({ scope: 'openid', loginHint: 'ada', delivery: { mode: 'ping', clientNotificationToken: new Sensitive(bearer) } }),
    );
    cases.push({ name: `Sensitive of ${from} as the clientNotificationToken`, got: worked(!initiate), want: 'used' });
    const ping = await errorOf(async () =>
      oidc.cibaHandlePing({ authorization: `Bearer ${bearer}` }, { auth_req_id: 'r' }, new Sensitive(bearer)),
    );
    cases.push({ name: `Sensitive of ${from} as the expected token of a ping`, got: worked(!ping), want: 'used' });
    const wrong = await errorOf(async () =>
      oidc.cibaHandlePing({ authorization: `Bearer ${bearer}x` }, { auth_req_id: 'r' }, new Sensitive(bearer)),
    );
    cases.push({ name: `Sensitive of ${from}: a ping with another bearer`, got: wrong ? 'refused' : 'accepted', want: 'refused' });
  }
  return cases;
}
