/**
 * A runnable reactor — CONTRACT.md §22.
 *
 * Three hooks in one process:
 *
 * - `token.pre_issue` — enrich the token with `ext.` claims (mutable).
 * - `login.post_auth` — veto a sign-in from an embargoed region, or demand
 *   step-up MFA (veto-only).
 * - `grant.pre_assign` — four-eyes: refuse a self-granted admin role
 *   (veto-only).
 *
 * ```bash
 * export AXIAM_AMQP_URL='amqps://reactor:secret@broker.example.com:5671/%2f'
 * export AXIAM_TENANT_ID='11111111-1111-1111-1111-111111111111'
 * export AXIAM_REACTOR_ID='99999999-9999-9999-9999-999999999999'
 * export AXIAM_AMQP_SIGNING_KEY_HEX='…64 hex chars…'
 * npx tsx examples/reactor/index.ts
 * ```
 *
 * ## Before this runs, register the reactor (§22.9)
 *
 * ```bash
 * curl -X POST https://axiam.example.com/api/v1/reactors \
 *   -H "Authorization: Bearer $ADMIN_TOKEN" \
 *   -H 'Content-Type: application/json' \
 *   -d '{
 *         "name": "example-reactor",
 *         "events": ["token.pre_issue", "login.post_auth", "grant.pre_assign"],
 *         "mode": "intercept",
 *         "priority": 10,
 *         "timeout_ms": 500
 *       }'
 * ```
 *
 * The response carries the `id` this process needs as `AXIAM_REACTOR_ID`, and
 * the server declares the queue. **This process declares nothing** (§22.1).
 *
 * Note what the registration deliberately omits: `failure_policy`. Two of the
 * three events default to `fail_closed`, and §22.8 says the strictest default
 * wins — so this reactor being unreachable **denies** logins and grants, while
 * token enrichment keeps flowing. That is the right shape, and it is why naming
 * the policy explicitly is usually a mistake.
 *
 * ## What this example does not do
 *
 * It does not hook `authz.check`, `authz.check_batch` or `token.introspect`,
 * because §22.7 makes them un-hookable: a reactor round-trip is milliseconds and
 * the check path's budget is microseconds. External input on an authorization
 * decision belongs in a **deny grant**, which the engine evaluates at hot-path
 * cost.
 */

import { Sensitive } from 'axiam-sdk/amqp';
import {
  REACTOR_EVENTS,
  allow,
  chainedPatch,
  defaultFailurePolicyFor,
  deny,
  eventSpec,
  mutate,
  patchFieldAllowed,
  reactorHandlers,
  reactorQueueName,
  reactorServe,
  requireStepUp,
  type ReactorDecision,
  type ReactorEvent,
} from 'axiam-sdk/amqp';
import type { TelemetryEvent } from 'axiam-sdk';

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

async function main(): Promise<void> {
  const tenantId = env('AXIAM_TENANT_ID');
  const reactorId = env('AXIAM_REACTOR_ID');

  // The tenant's HKDF-derived AMQP subkey (§8 v2), fetched from the management
  // API and wrapped in `Sensitive` so it cannot be printed, logged or serialized
  // by accident (§22.12). NEVER hard-code one.
  const signingKey = new Sensitive(Buffer.from(env('AXIAM_AMQP_SIGNING_KEY_HEX'), 'hex'));

  // One handler per event (§22.14) instead of a switch whose `default:` arm
  // answers `allow` on behalf of code that never ran. A misspelled key is a
  // COMPILE error here; an event nobody bound abstains, so the registration's
  // failure_policy decides rather than this file.
  const handlers = {
    [REACTOR_EVENTS.TOKEN_PRE_ISSUE]: enrichToken,
    [REACTOR_EVENTS.LOGIN_POST_AUTH]: screenLogin,
    [REACTOR_EVENTS.GRANT_PRE_ASSIGN]: fourEyes,
  };

  // The strictest default among the events we registered for (§22.8), derived
  // from the handlers actually bound rather than from a restatement of the
  // registration — so the two cannot drift apart. Shown here because it is
  // worth knowing before you go live, not because the SDK needs it: the server
  // derives it from the registration.
  const policy = defaultFailurePolicyFor(Object.keys(handlers));
  console.log(`failure policy when this reactor is unreachable: ${policy}`);
  console.log(`consuming ${reactorQueueName(tenantId, reactorId)} (declared by the server)`);

  // SIGINT drains the in-flight event and returns (§18) — it does not abandon a
  // dispatch the server is still waiting on.
  const controller = new AbortController();
  process.once('SIGINT', () => {
    console.log('shutting down; draining in-flight events');
    controller.abort();
  });

  await reactorServe(
    {
      amqpUrl: env('AXIAM_AMQP_URL'),
      tenantId,
      reactorId,
      signingKey,
      signal: controller.signal,
      logger: {
        warn(event, message, context) {
          console.warn(`[${event}] ${message}`, context ?? {});
        },
      },
      telemetryHook(event: TelemetryEvent) {
        if (event.type === 'requestEnd') {
          // `pathTemplate` is the registry event name — a bounded label set,
          // never a correlation id (§19).
          console.log(`reactor ${event.pathTemplate} finished in ${event.durationMs}ms: ${event.outcome}`);
        }
      },
    },
    reactorHandlers(handlers),
  );
}

/**
 * `token.pre_issue` is the one mutable event here, and its allow-list is the
 * `ext.` namespace and nothing else — `sub`, `aud`, `exp` and every other
 * standard claim are unreachable, because none of them begins with `ext.`.
 */
function enrichToken(event: ReactorEvent): ReactorDecision {
  const sub = event.payload.sub;
  if (typeof sub !== 'string') return allow();

  const patch: Record<string, string> = {
    'ext.cost_center': `cc-${sub.length}`,
    'ext.department': 'engineering',
  };

  // A chained event carries what an earlier reactor already decided, so you can
  // decide against the state that will actually commit. It is read-only context
  // — do NOT copy it into your own patch; the server merges (§22.6).
  const prior = chainedPatch(event);
  if (prior && typeof prior === 'object' && 'ext.department' in prior) {
    // A higher-priority reactor will overwrite ours anyway, so do not contest
    // the key.
    delete patch['ext.department'];
  }

  // Optional self-check. The runtime will NOT prune a forbidden key for you
  // (§22.4 rule 1): one bad key rejects the whole patch server-side, and
  // silently dropping it would leave you believing a field was set.
  const spec = eventSpec(REACTOR_EVENTS.TOKEN_PRE_ISSUE);
  if (spec) {
    for (const key of Object.keys(patch)) {
      if (!patchFieldAllowed(spec, key)) {
        console.warn(`patch key ${key} is outside the allow-list and will reject the whole patch`);
      }
    }
  }

  return mutate(patch);
}

/**
 * `login.post_auth` fires on password sign-in, on SAML ACS and on the OIDC
 * callback — after the credentials verify and before any session or token is
 * issued (§22.5).
 */
function screenLogin(event: ReactorEvent): ReactorDecision {
  const ip = typeof event.payload.ip === 'string' ? event.payload.ip : '';

  if (ip.startsWith('198.51.100.')) {
    // A deny with no reason still denies; the reason is for the audit trail.
    return deny('embargoed region');
  }

  if (ip.startsWith('203.0.113.')) {
    // `require_mfa` rides on `allow` and is valid on this event only.
    //
    // Caveat worth knowing: the federated paths (SAML ACS, OIDC callback) have
    // no step-up branch, so a `require_mfa` answer there FAILS the sign-in
    // rather than being dropped. A reactor that needs step-up on a federated
    // login answers `deny` and drives enrolment out of band.
    return requireStepUp();
  }

  return allow();
}

/** The values of `grantee_kind` this reactor knows (CONTRACT.md §22.5). */
const GRANTEE_KINDS = new Set([
  'user',
  'service_account',
  'group',
  'role',
  'group_members',
  'role_scope',
  'deny_removal',
  'permission_action',
  'resource_parent',
  'scope_name',
]);

/**
 * `grant.pre_assign` is veto-only: it can refuse a change, and it cannot rewrite one.
 * `grantee_kind` says which change is asked about; one this code does not know is refused,
 * because approving it would approve something it did not understand.
 */
function fourEyes(event: ReactorEvent): ReactorDecision {
  const { grantee_kind: kind, actor_id: actor, user_id: user, role_id: role } = event.payload;

  if (typeof kind !== 'string' || !GRANTEE_KINDS.has(kind)) {
    return deny('unknown kind of change');
  }
  if (kind === 'user' && role === process.env.ADMIN_ROLE_ID && actor === user) {
    return deny('admin cannot be self-granted; needs a second approver');
  }
  return allow();
}

void main().catch((err: unknown) => {
  // The name only: an error of a broker dial must not put the URL, which holds a password, in a log.
  console.error('the reactor failed:', err instanceof Error ? err.name : 'unknown error');
  process.exitCode = 1;
});
