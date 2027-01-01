/**
 * The plan a manifest reconciles to — CONTRACT.md §27.6.
 */

import { NetworkError } from '../../core/errors.js';
import type { Sensitive } from '../../core/sensitive.js';
import {
  inheritOf,
  resourceKeyOf,
  roleKeyOf,
  type ManagementManifest,
  type NetworkSpec,
  type RoleBinding,
} from './spec.js';

/**
 * What reconciling one spec would do. `remove` exists for role bindings only:
 * an assignment of a role the manifest names, on a scope it does not list
 * (§27.6.1, contract 1.75).
 */
export type Change = 'create' | 'update' | 'remove' | 'no-change';

/** Which part of the manifest an action came from. */
export type Target =
  | 'resource'
  | 'scope'
  | 'permission'
  | 'role'
  | 'role-grant'
  | 'group'
  | 'group-role'
  | 'user'
  | 'user-role'
  | 'group-member'
  | 'service-account'
  | 'service-account-role'
  | 'network-policy'
  | 'network-segment'
  | 'network-profile';

/** One step of a plan. */
export interface PlannedAction {
  /** Whether this step creates, updates, or does nothing. */
  change: Change;
  /** What kind of thing it acts on. */
  target: Target;
  /** The manifest key it came from, for a human reading the plan. */
  key: string;
  /** A one-line description, stable across runs so plans can be diffed. */
  summary: string;
}

/**
 * The ordered set of actions that would reconcile a manifest.
 *
 * Ordering is derived, not incidental: resources (parents before children),
 * then scopes, permissions, roles, role grants, groups, group bindings, users,
 * and finally the user bindings that need all of the above to exist. A `network`
 * section (contract 1.62, §27.6.2) follows, in its own order: the policy, then
 * the segments, then the profiles — a profile after its segment. Two plans
 * over unchanged state are equal, in the same order (§27.6 rule 8) — a plan
 * that reorders between runs cannot be diffed, and diffing it is most of the
 * reason it exists.
 */
export interface ManagementPlan {
  /** Every step, including the no-ops. */
  actions: PlannedAction[];
}

/** The steps of `plan` that would actually change something. */
export function changes(plan: ManagementPlan): PlannedAction[] {
  return plan.actions.filter((a) => a.change !== 'no-change');
}

/**
 * Whether applying `plan` would change nothing.
 *
 * This is the §27.6 rule 6 acceptance test: `apply` then `plan` must land
 * here, or the SDK has a drift-detection bug.
 */
export function isConverged(plan: ManagementPlan): boolean {
  return changes(plan).length === 0;
}

/**
 * What actually happened to one planned step.
 *
 * Named `StepOutcome` rather than `Outcome` because `core/telemetry` already
 * exports an `Outcome` — the success/failure of a single request — and two
 * exported types of that name in one package is one too many.
 */
export type StepOutcome =
  | {
      /** The step ran and the thing now exists. */
      status: 'created';
      /**
       * §27.5 rule 5 (contract 1.51): the one-time `client_secret` a
       * `service_accounts` `Create` action returned. `undefined` for every
       * other kind of `created` step. **This is the only place this secret
       * is ever surfaced** — `apply` never calls `rotate_secret` to
       * reconcile anything, so a caller who discards this value has
       * destroyed the credential just as surely as discarding
       * `service_accounts.create`'s own return value would.
       */
      serviceAccountSecret?: Sensitive<string>;
    }
  | {
      /** The step ran and the thing was updated. */
      status: 'updated';
    }
  | {
      /** The step ran and the role assignment is gone. */
      status: 'removed';
    }
  | {
      /** A no-op step; nothing was sent. */
      status: 'unchanged';
    }
  | {
      /** The step failed. Everything before it has already happened. */
      status: 'failed';
      /**
       * §27.6.1 item 5: a drifted grant was revoked and the new one refused, so the role holds
       * neither. Losing a `deny` grant widens access. The next run plans a `create`.
       */
      holdsNeither?: true;
      /** The error the server or transport gave. */
      message: string;
      /**
       * The `reason_code` of a `409` (contract 1.62, §27.6.2 item 5), as the
       * server spelled it — `stale_version`, `strands_profile`, `has_children`,
       * `profile_exists`, `duplicate_vlan`, … The vocabulary is open: an
       * unknown value is surfaced verbatim. Absent for every other failure and
       * for a `409` whose body names none. Branch on this, never on `message`.
       */
      reasonCode?: string;
    }
  | {
      /** Never attempted, because an earlier step failed. */
      status: 'not-attempted';
    }
  | {
      /**
       * §27.6.1 item 2 (contract 1.51): a role-binding `Update` is
       * `unassign` then `assign`, and the `assign` half failed — the
       * subject now holds neither the old binding nor the new one, unless
       * `restoreSucceeded`. The SDK attempted to re-assign the previous
       * binding (same resource, same `inherit`) and reports both outcomes,
       * rather than leaving the caller to discover the gap on their own.
       */
      status: 'rebind-failed';
      /** The error the `assign` half gave. */
      message: string;
      /** Whether re-assigning the PREVIOUS binding succeeded. */
      restoreSucceeded: boolean;
      /** The error the restore attempt gave, if `restoreSucceeded` is `false`. */
      restoreMessage?: string;
    };

/** One planned step paired with what became of it. */
export interface AppliedStep {
  /** The step, exactly as `plan` reported it. */
  action: PlannedAction;
  /** What actually happened when it ran — or did not. */
  outcome: StepOutcome;
}

/** The step that stopped an apply, and why. */
export interface ManifestFailure {
  /** The step that failed. Everything before it has already happened. */
  action: PlannedAction;
  /** The error the server or transport gave. */
  message: string;
  /** The failed step's `reason_code`, when it was a `409` that named one (§27.6.2 item 5). */
  reasonCode?: string;
}

/**
 * The result of applying a manifest.
 *
 * **There is no transaction here and this type does not pretend there is**
 * (§27.6 rule 7). These are independent HTTP endpoints; nothing spans them. If
 * step 12 of 30 fails, steps 1–11 have happened and will not be undone — so
 * every step's outcome is reported, execution stops at the first failure
 * rather than continuing blindly, and there is no `rollback` because this SDK
 * could not honour one. Fix the cause and re-apply: rule 6's idempotence is
 * what makes that safe.
 */
export interface ApplyReport {
  /** Each planned step paired with what became of it, in plan order. */
  steps: AppliedStep[];
}

/**
 * The failing step, if the apply stopped early.
 *
 * A `rebind-failed` step counts too (contract 1.51): the subject's role
 * binding did not end up in either the old or the new shape unless the
 * restore succeeded, which is exactly the "stops at the first failure"
 * condition §27.6 rule 7 describes, even though the step's own outcome is
 * not literally `'failed'`.
 */
export function failure(report: ApplyReport): ManifestFailure | undefined {
  const found = report.steps.find(
    (s) => s.outcome.status === 'failed' || s.outcome.status === 'rebind-failed',
  );
  if (!found) return undefined;
  const message =
    found.outcome.status === 'rebind-failed'
      ? `${found.outcome.message}${found.outcome.restoreSucceeded ? ' (previous binding restored)' : ` (restore also failed: ${found.outcome.restoreMessage ?? 'unknown error'})`}`
      : (found.outcome as { message: string }).message;
  const reasonCode =
    found.outcome.status === 'failed' ? found.outcome.reasonCode : undefined;
  return reasonCode === undefined
    ? { action: found.action, message }
    : { action: found.action, message, reasonCode };
}

/** Whether every step that was meant to run did. */
export function isComplete(report: ApplyReport): boolean {
  return failure(report) === undefined;
}

/** How many steps actually changed something. */
export function changedCount(report: ApplyReport): number {
  return report.steps.filter(
    (s) => ['created', 'updated', 'removed'].includes(s.outcome.status),
  ).length;
}

/**
 * Reject a manifest that cannot be reconciled, before any request is made.
 *
 * §27.6 rules 2 and 5 both land here. Every failure this catches would
 * otherwise surface halfway through an apply, with part of the tenant already
 * changed — which is the expensive moment to learn that a role refers to a
 * permission nobody declared.
 *
 * @internal
 */
export function validate(manifest: ManagementManifest): void {
  const problems: string[] = [];
  const resources = manifest.resources ?? [];
  const permissions = manifest.permissions ?? [];
  const roles = manifest.roles ?? [];
  const groups = manifest.groups ?? [];
  const users = manifest.users ?? [];
  const serviceAccounts = manifest.serviceAccounts ?? [];
  const network = manifest.network;

  const resourceKeys = new Set(resources.map((r) => r.key));
  const scopeKeys = new Set(resources.flatMap((r) => (r.scopes ?? []).map((s) => s.key)));
  const permissionKeys = new Set(permissions.map((p) => p.key));
  const roleKeys = new Set(roles.map((r) => r.key));
  const roleIsGlobal = new Map(roles.map((r) => [r.key, r.isGlobal ?? false] as const));
  const groupKeys = new Set(groups.map((g) => g.key));

  duplicates('resource', resources.map((r) => r.key), problems);
  duplicates('scope', resources.flatMap((r) => (r.scopes ?? []).map((s) => s.key)), problems);
  duplicates('permission', permissions.map((p) => p.key), problems);
  duplicates('role', roles.map((r) => r.key), problems);
  duplicates('group', groups.map((g) => g.key), problems);
  duplicates('user', users.map((u) => u.key), problems);
  duplicates('service account', serviceAccounts.map((s) => s.key), problems);

  // The server object is found by its natural name, so two specs sharing one would plan two
  // writes for one subject or role (RS-1).
  // A resource is identified by its name within a parent (§27.6 rule 2).
  const identities = new Map<string, string>();
  for (const resource of resources) {
    const identity = JSON.stringify([resource.name, resource.parent ?? null]);
    const first = identities.get(identity);
    if (first === undefined) identities.set(identity, resource.key);
    else {
      problems.push(`resource specs ${q(first)} and ${q(resource.key)} both name ${q(resource.name)} under the same parent`);
    }
  }
  naturalDuplicates('role', roles.map((r) => [r.key, r.name]), problems);
  naturalDuplicates('group', groups.map((g) => [g.key, g.name]), problems);
  naturalDuplicates('user', users.map((u) => [u.key, u.username]), problems);
  naturalDuplicates('service account', serviceAccounts.map((s) => [s.key, s.name]), problems);

  if (network !== undefined) validateNetwork(network, problems);

  for (const resource of resources) {
    if (resource.parent && !resourceKeys.has(resource.parent)) {
      problems.push(
        `resource ${q(resource.key)} names parent ${q(resource.parent)}, which no resource declares`,
      );
    }
  }
  for (const role of roles) {
    for (const grant of role.grants ?? []) {
      if (!permissionKeys.has(grant.permission)) {
        problems.push(
          `role ${q(role.key)} grants permission ${q(grant.permission)}, which no permission declares`,
        );
      }
      for (const scope of grant.scopes ?? []) {
        if (!scopeKeys.has(scope)) {
          problems.push(`role ${q(role.key)} scopes a grant to ${q(scope)}, which no scope declares`);
        }
      }
    }
  }

  /**
   * §27.6.1 item 2: validate one subject's `roles[]` — every binding names a
   * declared role and (when scoped) a declared resource, the subject holds
   * each role at most once per scope (the server keys an assignment on
   * `(subject, role, resource)`, tenant-wide being a scope of its own, whatever
   * `inherit` says), and a global role is never bound here with
   * `inherit: false` (the server refuses it with `400`; §27.6.1's MAY to check
   * it client-side).
   */
  function checkRoleBindings(kind: string, subjectKey: string, bindings: RoleBinding[]): void {
    const seen = new Set<string>();
    for (const binding of bindings) {
      const role = roleKeyOf(binding);
      const resource = resourceKeyOf(binding);
      if (!roleKeys.has(role)) {
        problems.push(`${kind} ${q(subjectKey)} is assigned role ${q(role)}, which no role declares`);
        continue;
      }
      if (resource !== undefined && !resourceKeys.has(resource)) {
        problems.push(
          `${kind} ${q(subjectKey)}'s binding of role ${q(role)} names resource ${q(resource)}, which no resource declares`,
        );
      }
      const scope = resource === undefined ? 'tenant-wide' : `on ${q(resource)}`;
      const triple = JSON.stringify([role, resource ?? null]);
      if (seen.has(triple)) {
        problems.push(
          `${kind} ${q(subjectKey)} is assigned role ${q(role)} ${scope} more than once — ` +
            'the server holds at most one assignment per (subject, role, resource)',
        );
      }
      seen.add(triple);
      if (!inheritOf(binding) && roleIsGlobal.get(role) === true) {
        problems.push(
          `${kind} ${q(subjectKey)} binds global role ${q(role)} with inherit: false, which the server refuses ` +
            '(a global role ignores resource scope)',
        );
      }
      // CONTRACT 1.52 N6.2 (C-12): "An object binding requires resource.
      // inherit without a resource is refused client-side." `inherit`
      // names which of a RESOURCE's descendants a binding reaches — with no
      // resource stated there is nothing for `inherit: false` to mean. A
      // stated `inherit: true` with no resource is NOT refused here: rule
      // 2's other clause treats it as accepted and planned exactly like an
      // omitted one (a plain, tenant-wide binding), so only the `false`
      // value — inheritOf(binding) === false, i.e. explicitly stated,
      // never the true/omitted default — triggers this.
      if (resource === undefined && !inheritOf(binding)) {
        problems.push(
          `${kind} ${q(subjectKey)} binds role ${q(role)} with inherit: false and no resource — ` +
            'inherit is meaningful only on a resource-scoped binding (CONTRACT.md §27.6.1 item 2)',
        );
      }
    }
  }

  for (const group of groups) {
    checkRoleBindings('group', group.key, group.roles ?? []);
  }
  for (const user of users) {
    checkRoleBindings('user', user.key, user.roles ?? []);
    for (const group of user.groups ?? []) {
      if (!groupKeys.has(group)) {
        problems.push(`user ${q(user.key)} is in group ${q(group)}, which no group declares`);
      }
    }
  }
  for (const serviceAccount of serviceAccounts) {
    checkRoleBindings('service account', serviceAccount.key, serviceAccount.roles ?? []);
  }

  try {
    topologicalOrder(manifest);
  } catch (err) {
    problems.push((err as Error).message);
  }

  if (problems.length) {
    throw new NetworkError(
      `manifest is not reconcilable (${problems.length} problem(s)): ${problems.join('; ')}`,
    );
  }
}

const q = (s: string) => JSON.stringify(s);

/**
 * §27.6.2 item 1: the `network` section's refusals, all before any request.
 *
 * A natural key named twice (two segments with one site, kind and name; two
 * profiles for one segment; two policies) cannot be reconciled with one server
 * row. Neither can a segment that lists one Filter-Id twice: `filter_ids` is
 * compared as a set, and a set has no repeated member. A profile whose
 * `segment` names no segment spec is a dangling key (§27.6 rule 2).
 */
function validateNetwork(network: NetworkSpec, problems: string[]): void {
  if (Array.isArray(network.policy)) {
    problems.push('network declares more than one policy; the tenant has exactly one');
  }
  const segments = network.segments ?? [];
  const profiles = network.profiles ?? [];

  duplicates('network segment', segments.map((s) => s.key), problems);
  const naturalKeys = new Set<string>();
  for (const segment of segments) {
    const natural = `${segment.site}/${segment.kind}/${segment.name}`;
    if (naturalKeys.has(natural)) {
      problems.push(
        `network segment ${q(natural)} (site, kind, name) is declared more than once`,
      );
    }
    naturalKeys.add(natural);
    const seenFilters = new Set<string>();
    for (const filter of segment.filterIds ?? []) {
      if (seenFilters.has(filter)) {
        problems.push(
          `network segment ${q(segment.key)} lists Filter-Id ${q(filter)} more than once in filterIds`,
        );
      }
      seenFilters.add(filter);
    }
  }

  const segmentKeys = new Set(segments.map((s) => s.key));
  const profiled = new Set<string>();
  for (const profile of profiles) {
    if (!segmentKeys.has(profile.segment)) {
      problems.push(
        `network profile names segment ${q(profile.segment)}, which no network segment declares`,
      );
    }
    if (profiled.has(profile.segment)) {
      problems.push(`network segment ${q(profile.segment)} has more than one profile in the manifest`);
    }
    profiled.add(profile.segment);
    // §27.6.2 item 4 (contract 1.62, Q3): `termination_action` has no "none" in a manifest —
    // the server would write its default — so a stated `null` is refused here, before any request.
    if (profile.terminationAction === null) {
      problems.push(
        `network profile of segment ${q(profile.segment)} states terminationAction as null; ` +
          'it has no "none" in a manifest (leave it out to keep the server default)',
      );
    }
  }
}

function duplicates(kind: string, keys: string[], problems: string[]): void {
  const seen = new Set<string>();
  for (const key of keys) {
    if (seen.has(key)) problems.push(`${kind} key ${q(key)} is declared more than once`);
    seen.add(key);
  }
}

function naturalDuplicates(
  kind: string,
  specs: Array<readonly [key: string, name: string]>,
  problems: string[],
): void {
  const seen = new Map<string, string>();
  for (const [key, name] of specs) {
    const first = seen.get(name);
    if (first === undefined) seen.set(name, key);
    else problems.push(`${kind} specs ${q(first)} and ${q(key)} both name ${q(name)}`);
  }
}

/**
 * Resource keys ordered so a parent always precedes its children.
 *
 * Throws on a cycle rather than looping: a resource graph with a cycle has no
 * valid creation order, and discovering that by hanging is worse than
 * discovering it by message.
 *
 * @internal
 */
export function topologicalOrder(manifest: ManagementManifest): string[] {
  const resources = manifest.resources ?? [];
  const parents = new Map(resources.map((r) => [r.key, r.parent]));
  const order: string[] = [];
  const placed = new Set<string>();

  // Iterate the manifest's own order so the result is stable run to run
  // (§27.6 rule 8), rather than a map traversal order that is not.
  for (const resource of resources) {
    const chain: string[] = [];
    const guard = new Set<string>();
    let cursor: string | undefined = resource.key;
    while (cursor !== undefined && !placed.has(cursor)) {
      if (guard.has(cursor)) {
        throw new NetworkError(
          `resource parent graph has a cycle through ${q(cursor)}; there is no order in which ` +
            `these can be created`,
        );
      }
      guard.add(cursor);
      chain.push(cursor);
      cursor = parents.get(cursor);
    }
    for (const key of chain.reverse()) {
      if (!placed.has(key)) {
        placed.add(key);
        order.push(key);
      }
    }
  }
  return order;
}
