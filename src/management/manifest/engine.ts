/**
 * Reconciling a manifest against a live tenant — CONTRACT.md §27.6.
 */

import { byCodeUnit } from '../../core/compare.js';
import { NetworkError } from '../../core/errors.js';
import { ConflictError, ValidationError, NotFoundError } from '../errors.js';
import type { Sensitive } from '../../core/sensitive.js';
import type { AxiamClient } from '../../rest/client.js';
import * as models from '../models.js';
import type {
  ApplyReport,
  ManagementPlan,
  StepOutcome,
  PlannedAction,
  Target,
} from './plan.js';
import { topologicalOrder, validate } from './plan.js';
import {
  inheritOf,
  resourceKeyOf,
  roleKeyOf,
  type GrantSpec,
  type ManagementManifest,
  type NetworkProfileSpec,
  type NetworkSegmentSpec,
  type ResourceSpec,
  type RoleBinding,
} from './spec.js';

/** How many items a planning read asks for per page. */
const PLAN_PAGE = 200;

/** Manifest keys resolved to server ids, built during planning. */
interface Resolved {
  resources: Map<string, string>;
  scopes: Map<string, string>;
  permissions: Map<string, string>;
  roles: Map<string, string>;
  groups: Map<string, string>;
  users: Map<string, string>;
  serviceAccounts: Map<string, string>;
  /** Network segment key -> id (§27.6.2 item 4: a new segment's id comes from its create response). */
  segments: Map<string, string>;
  /**
   * Network segment key -> the `version` a profile write must send as
   * `segment_version`: the read's at plan time, replaced by the response of
   * this apply's own `create_segment` / `replace_segment` (§27.6.2 item 4).
   */
  segmentVersions: Map<string, number>;
}

const emptyResolved = (): Resolved => ({
  resources: new Map(),
  scopes: new Map(),
  permissions: new Map(),
  roles: new Map(),
  groups: new Map(),
  users: new Map(),
  serviceAccounts: new Map(),
  segments: new Map(),
  segmentVersions: new Map(),
});

/** Which kind of subject a role-binding step acts on — one set of step kinds serves all three (§27.6.1 item 2). */
type BindingSubjectKind = 'group' | 'user' | 'service-account';

/** One direct assignment the server holds for a (role, subject) pair. */
interface ExistingBinding {
  resourceId?: string;
  inherit: boolean;
  tenantScope?: string[];
}

/** Role id -> subject id -> every direct assignment of that role to that subject. */
type RoleBindings = Map<string, Map<string, ExistingBinding[]>>;

/** One executable step, carrying manifest keys rather than ids. */
type Step =
  | { kind: 'noop' }
  | { kind: 'create-resource'; key: string; name: string; resourceType: string; parent?: string; metadata?: unknown }
  | { kind: 'update-resource'; key: string; resourceType?: string; metadata?: unknown; metadataStated: boolean }
  | { kind: 'create-scope'; resource: string; key: string; name: string; description: string }
  | { kind: 'create-permission'; key: string; action: string; description: string }
  | { kind: 'update-permission'; key: string; description: string }
  | { kind: 'create-role'; key: string; name: string; description: string; isGlobal: boolean }
  | { kind: 'update-role'; key: string; description: string; isGlobal: boolean }
  | {
      kind: 'grant-permission';
      role: string;
      permission: string;
      effect?: models.PermissionEffect;
      scopes: string[];
    }
  | {
      /**
       * A held grant whose stated `effect` or scopes differ (§27.6.1 item 5): revoke, then grant.
       * `scopeKeys` are the manifest's scopes; without them `heldScopeIds` are carried over.
       */
      kind: 'regrant-permission';
      role: string;
      permission: string;
      effect: models.PermissionEffect;
      scopeKeys?: string[];
      heldScopeIds: string[];
    }
  | { kind: 'create-group'; key: string; name: string; description: string }
  | { kind: 'update-group'; key: string; description: string }
  | {
      kind: 'create-user';
      key: string;
      username: string;
      email: string;
      password: models.CreateUserRequest['password'];
    }
  | { kind: 'update-user'; key: string; email: string }
  | { kind: 'add-group-member'; group: string; user: string }
  | { kind: 'create-service-account'; key: string; name: string; description?: string }
  | { kind: 'update-service-account'; key: string; description: string }
  | { kind: 'update-network-policy'; body: models.ReplaceNetworkPolicyRequest }
  | { kind: 'create-network-segment'; key: string; body: models.CreateNetworkSegmentRequest }
  | {
      kind: 'update-network-segment';
      key: string;
      id: string;
      body: models.ReplaceNetworkSegmentRequest;
    }
  | { kind: 'create-network-profile'; segment: string; profile: models.NetworkReplyProfileInput }
  | {
      kind: 'update-network-profile';
      segment: string;
      /** The profile's `version` as `plan` read it. */
      version: number;
      profile: models.NetworkReplyProfileInput;
    }
  | {
      /** A role bound to a subject the server does not yet hold — §27.6.1 item 2's `Create`. */
      kind: 'assign-role';
      subjectKind: BindingSubjectKind;
      role: string;
      subject: string;
      resource?: string;
      inherit: boolean;
      /** The `tenant_scope` the subject's other assignments of this role share (§27.6.1). */
      tenantScope?: string[];
      /** Whether the subject already holds the role elsewhere: a `409` then means an older server. */
      holdsRole: boolean;
    }
  | {
      /**
       * `inherit` drifted on a scope the subject holds — §27.6.1 item 2's
       * `Update`, always unassign then assign. `previous` is re-assigned if the
       * assign half fails.
       */
      kind: 'rebind-role';
      subjectKind: BindingSubjectKind;
      role: string;
      subject: string;
      inherit: boolean;
      previous: ExistingBinding;
    }
  | {
      /** An assignment on a scope the manifest does not list — §27.6.1's `Remove`. */
      kind: 'remove-role';
      subjectKind: BindingSubjectKind;
      role: string;
      subject: string;
      resourceId?: string;
      /** The scope in words, for the message when the unassign fails. */
      scope: string;
    };

/** The current state a plan is computed against. */
interface Snapshot {
  resources: models.Resource[];
  scopes: Map<string, models.Scope[]>;
  permissions: models.Permission[];
  roles: models.Role[];
  groups: models.Group[];
  users: models.UserResponse[];
  serviceAccounts: models.ServiceAccountResponse[];
  /** Role id -> the grants it holds, with their effect and scopes. */
  roleGrants: Map<string, models.ResolvedPermissionGrant[]>;
  /** Role id -> the assignments of each subject id (users). */
  roleUserBindings: RoleBindings;
  /** Role id -> the assignments of each subject id (groups). */
  roleGroupBindings: RoleBindings;
  /** Role id -> the assignments of each subject id (service accounts). */
  roleServiceAccountBindings: RoleBindings;
  groupMembers: Map<string, string[]>;
  /** Present only when the manifest has a `network` section (§27.6.2 item 3). */
  network?: {
    policy?: models.NetworkPolicyResponse;
    segments: models.NetworkSegmentResponse[];
    /** Profile per owning segment id. */
    profiles: Map<string, models.NetworkReplyProfile>;
  };
}

/** The last `plan` or `apply` of each session: every handle of one client shares its session. */
const lastRun = new WeakMap<object, Promise<unknown>>();

/**
 * `run`, after every earlier run of `session` has ended, however it ended
 * (CONTRACT.md §27.6.1, "Two runs on one client"): a run that reads between
 * another's unassign and assign plans a `Create` that loses the binding's
 * `tenant_scope`.
 */
function inTurn<T>(session: object, run: () => Promise<T>): Promise<T> {
  const turn = (lastRun.get(session) ?? Promise.resolve()).then(run, run);
  lastRun.set(session, turn);
  return turn;
}

/** The declarative-management handle, reached as `client.manifest`. */
export class ManifestApi {
  readonly #client: AxiamClient;

  /** @internal — reached through `client.manifest`, never constructed directly. */
  constructor(client: AxiamClient) {
    this.#client = client;
  }

  /**
   * What reconciling `manifest` would do. **Issues no writes.** Waits for a
   * running `plan` or `apply` of the same client first.
   */
  async plan(manifest: ManagementManifest): Promise<ManagementPlan> {
    // Pinned now, not after the wait: a sign-in in between refuses this run.
    const handle = new ManifestApi(this.#client.pinned());
    return inTurn(this.#client.session, () => handle.#plan(manifest));
  }

  async #plan(manifest: ManagementManifest): Promise<ManagementPlan> {
    validate(manifest);
    const snapshot = await this.#read(manifest);
    return { actions: this.#compute(manifest, snapshot).map((s) => s.action) };
  }

  /**
   * Reconcile `manifest`, stopping at the first failure.
   *
   * Re-running after fixing the cause is the recovery path, and is safe:
   * applying twice converges (§27.6 rule 6). Waits for a running `plan` or
   * `apply` of the same client first; another client or process is not waited for.
   */
  async apply(manifest: ManagementManifest): Promise<ApplyReport> {
    const handle = new ManifestApi(this.#client.pinned());
    return inTurn(this.#client.session, () => handle.#apply(manifest));
  }

  async #apply(manifest: ManagementManifest): Promise<ApplyReport> {
    validate(manifest);
    const snapshot = await this.#read(manifest);
    const steps = this.#compute(manifest, snapshot);
    const resolved = this.#resolvedFrom(manifest, snapshot);
    return this.#execute(steps, resolved);
  }

  // -------------------------------------------------------------------
  // Read
  // -------------------------------------------------------------------

  async #read(manifest: ManagementManifest): Promise<Snapshot> {
    const c = this.#client;
    const start = { limit: PLAN_PAGE };
    // A manifest that states only `network` (contract 1.62, §27.6.2) reads only
    // the network: the tenant-shape reads below are for specs it does not have,
    // and the namespace is human-only with its own permissions, so a caller who
    // may administer segments need not be allowed to list users to plan them.
    // Every manifest with any other section reads exactly what it read before.
    if (manifest.network !== undefined && !hasShapeSections(manifest)) {
      return {
        resources: [],
        scopes: new Map(),
        permissions: [],
        roles: [],
        groups: [],
        users: [],
        serviceAccounts: [],
        roleGrants: new Map(),
        roleUserBindings: new Map(),
        roleGroupBindings: new Map(),
        roleServiceAccountBindings: new Map(),
        groupMembers: new Map(),
        network: await this.#readNetwork(manifest.network, start),
      };
    }
    const resources = await c.resources.listAll(start);
    const permissions = await c.permissions.listAll(start);
    const roles = await c.roles.listAll(start);
    const groups = await c.groups.listAll(start);
    const users = await c.users.listAll(start);
    const serviceAccounts = (manifest.serviceAccounts ?? []).length
      ? await c.serviceAccounts.listAll(start)
      : [];

    // Only the resources, roles and groups the manifest could match: a tenant
    // with a thousand resources should not cost a thousand scope reads to plan
    // five.
    const scopes = new Map<string, models.Scope[]>();
    for (const resource of resources) {
      if ((manifest.resources ?? []).some((s) => s.name === resource.name)) {
        scopes.set(resource.id, await c.scopes.list(resource.id));
      }
    }
    const roleGrants = new Map<string, models.ResolvedPermissionGrant[]>();
    const roleUserBindings: RoleBindings = new Map();
    const roleGroupBindings: RoleBindings = new Map();
    const roleServiceAccountBindings: RoleBindings = new Map();
    for (const role of roles) {
      if (!(manifest.roles ?? []).some((s) => s.name === role.name)) continue;
      roleGrants.set(role.id, await c.roles.listPermissions(role.id));
      roleUserBindings.set(role.id, bySubject(await c.roles.listUsers(role.id), (a) => a.user.id));
      roleGroupBindings.set(role.id, bySubject(await c.roles.listGroups(role.id), (a) => a.group.id));
      if (serviceAccounts.length) {
        roleServiceAccountBindings.set(
          role.id,
          bySubject(await c.roles.listServiceAccounts(role.id), (a) => a.service_account.id),
        );
      }
    }
    const groupMembers = new Map<string, string[]>();
    for (const group of groups) {
      if (!(manifest.groups ?? []).some((s) => s.name === group.name)) continue;
      groupMembers.set(group.id, (await c.groups.listMembersAll(group.id, start)).map((u) => u.id));
    }

    return {
      resources,
      scopes,
      permissions,
      roles,
      groups,
      users,
      serviceAccounts,
      roleGrants,
      roleUserBindings,
      roleGroupBindings,
      roleServiceAccountBindings,
      groupMembers,
      network: manifest.network ? await this.#readNetwork(manifest.network, start) : undefined,
    };
  }

  /**
   * §27.6.2 item 3: `get_policy`, `list_segments` and `list_profiles`, each
   * list walked to exhaustion, and nothing else — `plan` issues `GET`s only.
   * A section that states no policy does not read it; one that states no
   * profile does not list them.
   */
  async #readNetwork(
    spec: NonNullable<ManagementManifest['network']>,
    start: { limit: number },
  ): Promise<NonNullable<Snapshot['network']>> {
    const c = this.#client;
    const policy = spec.policy ? await c.network.getPolicy() : undefined;
    const wantSegments = (spec.segments ?? []).length > 0 || (spec.profiles ?? []).length > 0;
    const segments = wantSegments ? await c.network.listSegmentsAll(undefined, start) : [];
    const profiles = new Map<string, models.NetworkReplyProfile>();
    if ((spec.profiles ?? []).length) {
      for (const profile of await c.network.listProfilesAll(start)) {
        profiles.set(profile.segment_id, profile);
      }
    }
    return { policy, segments, profiles };
  }

  // -------------------------------------------------------------------
  // Plan
  // -------------------------------------------------------------------

  #resolvedFrom(manifest: ManagementManifest, snapshot: Snapshot): Resolved {
    const resolved = emptyResolved();
    this.#compute(manifest, snapshot, resolved);
    return resolved;
  }

  #compute(
    manifest: ManagementManifest,
    snapshot: Snapshot,
    into: Resolved = emptyResolved(),
  ): Array<{ action: PlannedAction; step: Step }> {
    const resolved = into;
    const out: Array<{ action: PlannedAction; step: Step }> = [];
    const push = (change: PlannedAction['change'], target: Target, key: string, summary: string, step: Step) =>
      out.push({ action: { change, target, key, summary }, step });

    const specs = new Map((manifest.resources ?? []).map((r) => [r.key, r] as const));
    // `topologicalOrder` already rejected a cycle during validation.
    for (const key of topologicalOrder(manifest)) {
      const spec = specs.get(key) as ResourceSpec;
      const parentPending = spec.parent !== undefined && !resolved.resources.has(spec.parent);
      const parentId = spec.parent ? resolved.resources.get(spec.parent) : undefined;
      // A child whose parent is itself pending cannot already exist, so
      // matching it against a root of the same name would be wrong.
      const sameName = parentPending
        ? []
        : snapshot.resources.filter(
            (r) => r.name === spec.name && (r.parent_id ?? undefined) === parentId,
          );
      // §27.6 rule 2: the identity is a name within a parent, and the server does
      // not enforce it. Picking one would reconcile an arbitrary resource.
      if (sameName.length > 1) {
        throw new NetworkError(
          `resource ${JSON.stringify(spec.name)} (manifest key ${JSON.stringify(spec.key)}) matches ` +
            `${sameName.length} existing resources under the same parent`,
        );
      }
      const existing = sameName[0];
      const summary = `resource ${JSON.stringify(spec.name)} (${spec.resourceType})`;
      if (existing) {
        resolved.resources.set(spec.key, existing.id);
        // §27.6.1 item 1: metadata drift is JSON value equality of the whole
        // object, and a stated metadata is silent-about-nothing (rule 3) —
        // an UNSTATED metadata (the field left off the spec entirely) never
        // drifts, whatever the server holds; only a STATED one is compared.
        const metadataStated = 'metadata' in spec;
        const metadataDrifted = metadataStated && !deepEqual(spec.metadata, existing.metadata);
        const typeDrifted = existing.resource_type !== spec.resourceType;
        const drifted = typeDrifted || metadataDrifted;
        push(
          drifted ? 'update' : 'no-change',
          'resource',
          spec.key,
          summary,
          drifted
            ? {
                kind: 'update-resource',
                key: spec.key,
                resourceType: typeDrifted ? spec.resourceType : undefined,
                metadata: metadataDrifted ? spec.metadata : undefined,
                metadataStated: metadataDrifted,
              }
            : { kind: 'noop' },
        );
      } else {
        push('create', 'resource', spec.key, summary, {
          kind: 'create-resource',
          key: spec.key,
          name: spec.name,
          resourceType: spec.resourceType,
          parent: spec.parent,
          metadata: spec.metadata,
        });
      }
    }

    for (const key of topologicalOrder(manifest)) {
      const spec = specs.get(key) as ResourceSpec;
      const resourceId = resolved.resources.get(spec.key);
      const existingScopes = (resourceId && snapshot.scopes.get(resourceId)) || [];
      for (const scope of spec.scopes ?? []) {
        const found = existingScopes.find((s) => s.name === scope.name);
        const summary = `scope ${JSON.stringify(scope.name)} on ${JSON.stringify(spec.name)}`;
        if (found) {
          resolved.scopes.set(scope.key, found.id);
          push('no-change', 'scope', scope.key, summary, { kind: 'noop' });
        } else {
          push('create', 'scope', scope.key, summary, {
            kind: 'create-scope',
            resource: spec.key,
            key: scope.key,
            name: scope.name,
            description: scope.description,
          });
        }
      }
    }

    for (const spec of manifest.permissions ?? []) {
      const found = snapshot.permissions.find((p) => p.action === spec.action);
      const summary = `permission ${JSON.stringify(spec.action)}`;
      if (found) {
        resolved.permissions.set(spec.key, found.id);
        const drifted = found.description !== spec.description;
        push(
          drifted ? 'update' : 'no-change',
          'permission',
          spec.key,
          summary,
          drifted
            ? { kind: 'update-permission', key: spec.key, description: spec.description }
            : { kind: 'noop' },
        );
      } else {
        push('create', 'permission', spec.key, summary, {
          kind: 'create-permission',
          key: spec.key,
          action: spec.action,
          description: spec.description,
        });
      }
    }

    for (const spec of manifest.roles ?? []) {
      const found = snapshot.roles.find((r) => r.name === spec.name);
      const summary = `role ${JSON.stringify(spec.name)}`;
      const isGlobal = spec.isGlobal ?? false;
      if (found) {
        resolved.roles.set(spec.key, found.id);
        const drifted = found.description !== spec.description || found.is_global !== isGlobal;
        push(
          drifted ? 'update' : 'no-change',
          'role',
          spec.key,
          summary,
          drifted
            ? { kind: 'update-role', key: spec.key, description: spec.description, isGlobal }
            : { kind: 'noop' },
        );
      } else {
        push('create', 'role', spec.key, summary, {
          kind: 'create-role',
          key: spec.key,
          name: spec.name,
          description: spec.description,
          isGlobal,
        });
      }
    }

    // Role grants. A grant this manifest does not mention is left alone (§27.6 rule 3), which is
    // why there is no revoke; a mentioned one is compared field by field (§27.6.1 item 5).
    for (const spec of manifest.roles ?? []) {
      const roleId = resolved.roles.get(spec.key);
      const held = roleId ? snapshot.roleGrants.get(roleId) : undefined;
      for (const grant of spec.grants ?? []) {
        const permissionId = resolved.permissions.get(grant.permission);
        const current = permissionId
          ? held?.find((g) => g.permission.id === permissionId)
          : undefined;
        const summary = `role ${JSON.stringify(spec.name)} grants ${JSON.stringify(grant.permission)}`;
        if (!current) {
          push('create', 'role-grant', spec.key, summary, {
            kind: 'grant-permission',
            role: spec.key,
            permission: grant.permission,
            effect: grant.effect,
            scopes: grant.scopes ?? [],
          });
          continue;
        }
        const drift = grantDrift(grant, current, resolved.scopes);
        push(
          drift.length ? 'update' : 'no-change',
          'role-grant',
          spec.key,
          drift.length ? `${summary} (${drift.join('; ')})` : summary,
          drift.length
            ? {
                kind: 'regrant-permission',
                role: spec.key,
                permission: grant.permission,
                // An omitted member carries the held value: a deny never turns into an allow, and a
                // narrowed grant is never widened.
                effect: grant.effect ?? current.effect,
                scopeKeys: grant.scopes,
                heldScopeIds: current.scope_ids,
              }
            : { kind: 'noop' },
        );
      }
    }

    for (const spec of manifest.groups ?? []) {
      const found = snapshot.groups.find((g) => g.name === spec.name);
      const summary = `group ${JSON.stringify(spec.name)}`;
      if (found) {
        resolved.groups.set(spec.key, found.id);
        const drifted = found.description !== spec.description;
        push(
          drifted ? 'update' : 'no-change',
          'group',
          spec.key,
          summary,
          drifted
            ? { kind: 'update-group', key: spec.key, description: spec.description }
            : { kind: 'noop' },
        );
      } else {
        push('create', 'group', spec.key, summary, {
          kind: 'create-group',
          key: spec.key,
          name: spec.name,
          description: spec.description,
        });
      }
    }

    for (const spec of manifest.groups ?? []) {
      const groupId = resolved.groups.get(spec.key);
      this.#roleBindingSteps(
        'group',
        'group-role',
        spec.key,
        `group ${JSON.stringify(spec.name)}`,
        spec.roles ?? [],
        groupId,
        resolved,
        snapshot.roleGroupBindings,
        push,
      );
    }

    for (const spec of manifest.users ?? []) {
      const found = snapshot.users.find((u) => u.username === spec.username);
      const summary = `user ${JSON.stringify(spec.username)}`;
      if (found) {
        resolved.users.set(spec.key, found.id);
        const drifted = found.email !== spec.email;
        push(
          drifted ? 'update' : 'no-change',
          'user',
          spec.key,
          summary,
          drifted ? { kind: 'update-user', key: spec.key, email: spec.email } : { kind: 'noop' },
        );
      } else {
        // §27.6 rule 1: catch this here, before anything has been written,
        // rather than halfway through an apply.
        if (!spec.initialPassword) {
          throw new NetworkError(
            `user ${JSON.stringify(spec.username)} does not exist and would be created, but the ` +
              `spec carries no initialPassword`,
          );
        }
        push('create', 'user', spec.key, summary, {
          kind: 'create-user',
          key: spec.key,
          username: spec.username,
          email: spec.email,
          password: spec.initialPassword,
        });
      }
    }

    for (const spec of manifest.users ?? []) {
      const userId = resolved.users.get(spec.key);
      this.#roleBindingSteps(
        'user',
        'user-role',
        spec.key,
        `user ${JSON.stringify(spec.username)}`,
        spec.roles ?? [],
        userId,
        resolved,
        snapshot.roleUserBindings,
        push,
      );
      for (const groupKey of spec.groups ?? []) {
        const groupId = resolved.groups.get(groupKey);
        const present =
          !!groupId && !!userId && (snapshot.groupMembers.get(groupId) ?? []).includes(userId);
        push(
          present ? 'no-change' : 'create',
          'group-member',
          spec.key,
          `user ${JSON.stringify(spec.username)} is in group ${JSON.stringify(groupKey)}`,
          present ? { kind: 'noop' } : { kind: 'add-group-member', group: groupKey, user: spec.key },
        );
      }
    }

    // §27.6 rule 5's order: service accounts, then service-account/role
    // bindings, after users/user-role bindings.
    for (const spec of manifest.serviceAccounts ?? []) {
      const matches = snapshot.serviceAccounts.filter((s) => s.name === spec.name);
      // §27.6.1 item 3: the server does not enforce name uniqueness. Picking
      // one of several matches would reconcile an arbitrary account, so this
      // fails plan() itself (§27.6.1: "plan MUST fail... before apply writes
      // anything") — thrown here, before any step for ANY spec is returned.
      if (matches.length > 1) {
        throw new NetworkError(
          `service account name ${JSON.stringify(spec.name)} matches ${matches.length} existing accounts ` +
            `(client_id ${matches.map((m) => m.client_id).join(', ')}) — the server does not enforce unique ` +
            'names, and reconciling an ambiguous one would pick an arbitrary account',
        );
      }
      const found = matches[0];
      const summary = `service account ${JSON.stringify(spec.name)}`;
      if (found) {
        resolved.serviceAccounts.set(spec.key, found.id);
        // §27.6.1 item 3: description is the only field Update reconciles
        // (sparse, §27.4 rule 5) — status is not a manifest field in 1.51.
        const drifted = spec.description !== undefined && found.description !== spec.description;
        push(
          drifted ? 'update' : 'no-change',
          'service-account',
          spec.key,
          summary,
          drifted
            ? { kind: 'update-service-account', key: spec.key, description: spec.description! }
            : { kind: 'noop' },
        );
      } else {
        push('create', 'service-account', spec.key, summary, {
          kind: 'create-service-account',
          key: spec.key,
          name: spec.name,
          description: spec.description,
        });
      }
    }

    for (const spec of manifest.serviceAccounts ?? []) {
      const serviceAccountId = resolved.serviceAccounts.get(spec.key);
      this.#roleBindingSteps(
        'service-account',
        'service-account-role',
        spec.key,
        `service account ${JSON.stringify(spec.name)}`,
        spec.roles ?? [],
        serviceAccountId,
        resolved,
        snapshot.roleServiceAccountBindings,
        push,
      );
    }

    if (manifest.network && snapshot.network) {
      this.#networkSteps(manifest.network, snapshot.network, resolved, push);
    }

    return out;
  }

  /**
   * §27.6.2 — the `network` section: the policy, then the segments, then the
   * profiles, a profile after its segment (item 2). Every comparison is with
   * the value **as the read returns it** (item 3): a profile's effective
   * (clamped) `session_timeout_secs`, a segment's `filter_ids` as a set.
   * Silence is not an assertion (rule 3): a member left off never drifts, and
   * the `Update` body carries the read's value for it (item 4).
   */
  #networkSteps(
    spec: NonNullable<ManagementManifest['network']>,
    read: NonNullable<Snapshot['network']>,
    resolved: Resolved,
    push: (change: PlannedAction['change'], target: Target, key: string, summary: string, step: Step) => void,
  ): void {
    if (spec.policy) {
      // The tenant's policy always exists (the default, version 0, until it
      // first writes one), so it is never `Create`.
      const current = read.policy as models.NetworkPolicyResponse;
      const drifted = current.session_timeout_max_secs !== spec.policy.sessionTimeoutMaxSecs;
      push(
        drifted ? 'update' : 'no-change',
        'network-policy',
        'network.policy',
        'network policy (Session-Timeout cap)',
        drifted
          ? {
              kind: 'update-network-policy',
              body: {
                session_timeout_max_secs: spec.policy.sessionTimeoutMaxSecs,
                version: current.version,
              },
            }
          : { kind: 'noop' },
      );
    }

    const segments = spec.segments ?? [];
    for (const segment of segments) {
      const found = read.segments.find(
        (r) => r.site_key === segment.site && r.kind === segment.kind && r.name === segment.name,
      );
      const summary = `network segment ${JSON.stringify(`${segment.site}/${segment.kind}/${segment.name}`)}`;
      if (!found) {
        push('create', 'network-segment', segment.key, summary, {
          kind: 'create-network-segment',
          key: segment.key,
          body: segmentCreateBody(segment),
        });
        continue;
      }
      resolved.segments.set(segment.key, found.id);
      resolved.segmentVersions.set(segment.key, found.version);
      const drifted = segmentDrifted(segment, found);
      push(
        drifted ? 'update' : 'no-change',
        'network-segment',
        segment.key,
        summary,
        drifted
          ? {
              kind: 'update-network-segment',
              key: segment.key,
              id: found.id,
              body: segmentReplaceBody(segment, found),
            }
          : { kind: 'noop' },
      );
    }

    const bySegment = new Map((spec.profiles ?? []).map((p) => [p.segment, p] as const));
    for (const segment of segments) {
      const profile = bySegment.get(segment.key);
      if (!profile) continue;
      const segmentId = resolved.segments.get(segment.key);
      const found = segmentId ? read.profiles.get(segmentId) : undefined;
      const summary = `network profile of ${JSON.stringify(`${segment.site}/${segment.kind}/${segment.name}`)}`;
      if (!found) {
        push('create', 'network-profile', segment.key, summary, {
          kind: 'create-network-profile',
          segment: segment.key,
          profile: profileCreateInput(profile),
        });
        continue;
      }
      const drifted = profileDrifted(profile, found);
      push(
        drifted ? 'update' : 'no-change',
        'network-profile',
        segment.key,
        summary,
        drifted
          ? {
              kind: 'update-network-profile',
              segment: segment.key,
              version: found.version,
              profile: profileReplaceInput(profile, found),
            }
          : { kind: 'noop' },
      );
    }
  }

  /**
   * §27.6.1 item 2 — one subject's `roles[]` against the server's existing
   * assignments, for groups, users and service accounts alike. For each role
   * named, the natural key is `(subject, role, resource)` and the listed scopes
   * are the complete list: listed and held is `NoChange`, or `Update` when
   * `inherit` differs; listed and not held is `Create`; held and not listed is
   * `Remove`. `Create`s come first, then `Update`s, then `Remove`s (tenant-wide
   * first, then by resource id), so access both states give is never lost.
   *
   * @throws ValidationError when a `Create` has no single `tenant_scope` to carry.
   */
  #roleBindingSteps(
    subjectKind: BindingSubjectKind,
    target: Target,
    specKey: string,
    subjectLabel: string,
    bindings: RoleBinding[],
    subjectId: string | undefined,
    resolved: Resolved,
    existingByRole: RoleBindings,
    push: (change: PlannedAction['change'], target: Target, key: string, summary: string, step: Step) => void,
  ): void {
    const byRole = new Map<string, RoleBinding[]>();
    for (const binding of bindings) {
      const roleKey = roleKeyOf(binding);
      byRole.set(roleKey, [...(byRole.get(roleKey) ?? []), binding]);
    }
    for (const [roleKey, listed] of byRole) {
      const roleId = resolved.roles.get(roleKey);
      const existing =
        (roleId !== undefined && subjectId !== undefined ? existingByRole.get(roleId)?.get(subjectId) : undefined) ??
        [];
      const unlisted = new Map(existing.map((held) => [held.resourceId, held] as const));
      const head = `${subjectLabel} holds role ${JSON.stringify(roleKey)}`;
      const creates: Array<{ summary: string; resource?: string; inherit: boolean }> = [];
      const updates: Array<{ summary: string; inherit: boolean; previous: ExistingBinding }> = [];

      for (const binding of listed) {
        const resource = resourceKeyOf(binding);
        const resourceId = resource ? resolved.resources.get(resource) : undefined;
        const inherit = inheritOf(binding);
        // A resource still to be created holds nothing yet; it is not the tenant-wide scope.
        const pending = resource !== undefined && resourceId === undefined;
        const held = pending ? undefined : unlisted.get(resourceId);
        const summary =
          head + (resource ? ` on ${JSON.stringify(resource)}` : '') + (inherit ? '' : ' (inherit: false)');
        if (!held) {
          creates.push({ summary, resource, inherit });
          continue;
        }
        unlisted.delete(resourceId);
        if (held.inherit === inherit) push('no-change', target, specKey, summary, { kind: 'noop' });
        else updates.push({ summary, inherit, previous: held });
      }

      const tenantScope = creates.length ? commonTenantScope(existing, subjectLabel, roleKey) : undefined;
      for (const { summary, resource, inherit } of creates) {
        const carried = tenantScope ? ` (tenant_scope ${[...tenantScope].sort(byCodeUnit).join(', ')})` : '';
        push('create', target, specKey, summary + carried, {
          kind: 'assign-role',
          subjectKind,
          role: roleKey,
          subject: specKey,
          resource,
          inherit,
          tenantScope,
          holdsRole: existing.length > 0,
        });
      }
      for (const { summary, inherit, previous } of updates) {
        push('update', target, specKey, summary, {
          kind: 'rebind-role',
          subjectKind,
          role: roleKey,
          subject: specKey,
          inherit,
          previous,
        });
      }
      // `sort` would put the tenant-wide `undefined` last, so it sorts as `''`.
      const ids = [...unlisted.keys()].map((id) => id ?? '').sort(byCodeUnit);
      for (const resourceId of ids.map((id) => id || undefined)) {
        const scope = scopeName(resolved, resourceId);
        push('remove', target, specKey, `${head} ${scope}`, {
          kind: 'remove-role',
          subjectKind,
          role: roleKey,
          subject: specKey,
          resourceId,
          scope,
        });
      }
    }
  }

  // -------------------------------------------------------------------
  // Apply
  // -------------------------------------------------------------------

  async #execute(
    steps: Array<{ action: PlannedAction; step: Step }>,
    resolved: Resolved,
  ): Promise<ApplyReport> {
    const out: ApplyReport['steps'] = [];
    let stopped = false;
    for (const { action, step } of steps) {
      if (stopped) {
        out.push({ action, outcome: { status: 'not-attempted' } });
        continue;
      }
      if (step.kind === 'noop') {
        out.push({ action, outcome: { status: 'unchanged' } });
        continue;
      }
      try {
        const explicit = await this.#run(step, resolved);
        // §27.6.1 item 2 (contract 1.51): a 'rebind-role' step reports its
        // OWN outcome shape ('updated' on a clean rebind, 'rebind-failed'
        // when the re-assign half failed) rather than the generic
        // create/update inference below — #run returns it explicitly for
        // exactly that reason. §27.5 rule 5: a 'create-service-account'
        // step's outcome carries the one-time client_secret the same way.
        const outcome: StepOutcome =
          explicit ?? (action.change === 'create' ? { status: 'created' } : { status: 'updated' });
        out.push({ action, outcome });
        // §27.6 rule 7: a 'rebind-failed' outcome is a failure for the
        // purposes of "stop at the first failure" even though it did not
        // throw — the assign half of the rebind failed, and continuing to
        // the next planned step would blindly build on a subject whose
        // binding is not in the state the plan assumed (restored to the
        // OLD shape, or — if the restore itself failed too — in neither).
        if (outcome.status === 'rebind-failed' || outcome.status === 'failed') {
          stopped = true;
        }
      } catch (err) {
        stopped = true;
        out.push({ action, outcome: failedOutcome(step, err) });
      }
    }
    return { steps: out };
  }

  async #run(step: Step, resolved: Resolved): Promise<StepOutcome | undefined> {
    const c = this.#client;
    switch (step.kind) {
      case 'noop':
        return undefined;
      case 'create-resource': {
        const created = await c.resources.create({
          name: step.name,
          resource_type: step.resourceType,
          parent_id: step.parent ? lookup(resolved.resources, step.parent, 'resource') : undefined,
          metadata: step.metadata,
        });
        resolved.resources.set(step.key, created.id);
        return undefined;
      }
      case 'update-resource':
        await c.resources.update(lookup(resolved.resources, step.key, 'resource'), {
          resource_type: step.resourceType,
          metadata: step.metadataStated ? step.metadata : undefined,
        });
        return undefined;
      case 'create-scope': {
        const created = await c.scopes.create(
          lookup(resolved.resources, step.resource, 'resource'),
          { name: step.name, description: step.description },
        );
        resolved.scopes.set(step.key, created.id);
        return;
      }
      case 'create-permission': {
        const created = await c.permissions.create({
          action: step.action,
          description: step.description,
        });
        resolved.permissions.set(step.key, created.id);
        return;
      }
      case 'update-permission':
        await c.permissions.update(lookup(resolved.permissions, step.key, 'permission'), {
          description: step.description,
        });
        return;
      case 'create-role': {
        const created = await c.roles.create({
          name: step.name,
          description: step.description,
          is_global: step.isGlobal,
        });
        resolved.roles.set(step.key, created.id);
        return;
      }
      case 'update-role':
        await c.roles.update(lookup(resolved.roles, step.key, 'role'), {
          description: step.description,
          is_global: step.isGlobal,
        });
        return;
      case 'grant-permission':
        await c.roles.grantPermission(lookup(resolved.roles, step.role, 'role'), {
          permission_id: lookup(resolved.permissions, step.permission, 'permission'),
          effect: step.effect,
          scope_ids: step.scopes.length
            ? step.scopes.map((s) => lookup(resolved.scopes, s, 'scope'))
            : undefined,
        });
        return;
      case 'regrant-permission':
        return this.#regrant(step, resolved);
      case 'create-group': {
        const created = await c.groups.create({ name: step.name, description: step.description });
        resolved.groups.set(step.key, created.id);
        return undefined;
      }
      case 'update-group':
        await c.groups.update(lookup(resolved.groups, step.key, 'group'), {
          description: step.description,
        });
        return undefined;
      case 'create-user': {
        const created = await c.users.create({
          username: step.username,
          email: step.email,
          password: step.password,
        });
        resolved.users.set(step.key, created.id);
        return undefined;
      }
      case 'update-user':
        await c.users.update(lookup(resolved.users, step.key, 'user'), { email: step.email });
        return undefined;
      case 'add-group-member':
        await c.groups.addMember(lookup(resolved.groups, step.group, 'group'), {
          user_id: lookup(resolved.users, step.user, 'user'),
        });
        return undefined;
      case 'create-service-account': {
        const created = await c.serviceAccounts.create({ name: step.name, description: step.description });
        resolved.serviceAccounts.set(step.key, created.id);
        // §27.5 rule 5: this outcome MUST carry the one-time client_secret —
        // create returns it and no later `get` ever will again.
        return { status: 'created', serviceAccountSecret: created.client_secret };
      }
      case 'update-service-account':
        await c.serviceAccounts.update(lookup(resolved.serviceAccounts, step.key, 'service account'), {
          description: step.description,
        });
        return undefined;
      case 'update-network-policy':
        await c.network.replacePolicy(step.body);
        return undefined;
      case 'create-network-segment': {
        const created = await c.network.createSegment(step.body);
        // §27.6.2 item 4: the new segment's id, and the version a profile
        // written next must send as `segment_version`, come from this response.
        resolved.segments.set(step.key, created.id);
        resolved.segmentVersions.set(step.key, created.version);
        return undefined;
      }
      case 'update-network-segment': {
        const replaced = await c.network.replaceSegment(step.id, step.body);
        resolved.segmentVersions.set(step.key, replaced.version);
        return undefined;
      }
      case 'create-network-profile':
        await c.network.createProfile({
          segment_id: lookup(resolved.segments, step.segment, 'network segment'),
          segment_version: lookupVersion(resolved.segmentVersions, step.segment),
          profile: step.profile,
        });
        return undefined;
      case 'update-network-profile':
        await c.network.replaceProfile(lookup(resolved.segments, step.segment, 'network segment'), {
          version: step.version,
          segment_version: lookupVersion(resolved.segmentVersions, step.segment),
          profile: step.profile,
        });
        return undefined;
      case 'assign-role':
        await this.#assignExplicit(
          step.subjectKind,
          lookup(resolved.roles, step.role, 'role'),
          this.#subjectId(step.subjectKind, step.subject, resolved),
          step.resource ? lookup(resolved.resources, step.resource, 'resource') : undefined,
          step.inherit,
          step.tenantScope,
        );
        return undefined;
      case 'rebind-role':
        return this.#rebind(step, resolved);
      case 'remove-role':
        await this.#unassignForPlan(
          step.subjectKind,
          lookup(resolved.roles, step.role, 'role'),
          this.#subjectId(step.subjectKind, step.subject, resolved),
          step.resourceId,
        );
        return { status: 'removed' };
    }
  }

  /**
   * §27.6.1 item 5: there is no update endpoint, so a drifted grant is revoked and granted again,
   * and the role holds NEITHER between the two calls. A refused revoke leaves the old grant; a
   * `404` `not_found` on it counts as done.
   */
  async #regrant(
    step: Extract<Step, { kind: 'regrant-permission' }>,
    resolved: Resolved,
  ): Promise<StepOutcome> {
    const roleId = lookup(resolved.roles, step.role, 'role');
    const permissionId = lookup(resolved.permissions, step.permission, 'permission');
    const scopeIds = step.scopeKeys?.map((s) => lookup(resolved.scopes, s, 'scope')) ?? step.heldScopeIds;
    try {
      await this.#client.roles.revokePermission(roleId, permissionId);
    } catch (err) {
      if (!(err instanceof NotFoundError && err.error === 'not_found')) throw err;
    }
    try {
      await this.#client.roles.grantPermission(roleId, {
        permission_id: permissionId,
        effect: step.effect,
        scope_ids: scopeIds.length ? scopeIds : undefined,
      });
      return { status: 'updated' };
    } catch (err) {
      return {
        ...failedOutcome(step, err, '; the role now holds neither the old nor the new grant'),
        holdsNeither: true,
      };
    }
  }

  /** Look up the id `subjectKind` names on `step.subject`, from the right `resolved` map. */
  #subjectId(subjectKind: BindingSubjectKind, subjectKey: string, resolved: Resolved): string {
    switch (subjectKind) {
      case 'group':
        return lookup(resolved.groups, subjectKey, 'group');
      case 'user':
        return lookup(resolved.users, subjectKey, 'user');
      case 'service-account':
        return lookup(resolved.serviceAccounts, subjectKey, 'service account');
    }
  }

  /** `unassignFrom*` for `step.subjectKind`, at `resourceId` (undefined for the plain shape). */
  async #unassign(subjectKind: BindingSubjectKind, roleId: string, subjectId: string, resourceId: string | undefined): Promise<void> {
    switch (subjectKind) {
      case 'group':
        await this.#client.roles.unassignFromGroup(roleId, subjectId, resourceId);
        return;
      case 'user':
        await this.#client.roles.unassignFromUser(roleId, subjectId, resourceId);
        return;
      case 'service-account':
        await this.#client.roles.unassignFromServiceAccount(roleId, subjectId, resourceId);
        return;
    }
  }

  /**
   * {@link #unassign} for `apply` (contract 1.75, S2-R6): AXIAM's own `404`
   * (`error` is `not_found`) says the subject no longer holds what the plan
   * wanted gone, so it counts as done and yields `false`. Every other error is
   * thrown, a `404` of something in front of the server included. An unknown
   * role or subject answers `not_found` too; there is nothing to remove then.
   */
  async #unassignForPlan(...args: [BindingSubjectKind, string, string, string | undefined]): Promise<boolean> {
    try {
      await this.#unassign(...args);
      return true;
    } catch (err) {
      if (err instanceof NotFoundError && err.error === 'not_found') return false;
      throw err;
    }
  }

  /** `assignTo*` for `subjectKind`; `inherit` is sent only when `false`, an absent `tenantScope` not at all. */
  async #assignExplicit(
    subjectKind: BindingSubjectKind,
    roleId: string,
    subjectId: string,
    resourceId: string | undefined,
    inherit: boolean,
    tenantScope: string[] | undefined,
  ): Promise<void> {
    const body = {
      resource_id: resourceId,
      inherit: inherit ? undefined : false,
      tenant_scope: tenantScope,
    };
    switch (subjectKind) {
      case 'group':
        await this.#client.roles.assignToGroup(roleId, { group_id: subjectId, ...body });
        return;
      case 'user':
        await this.#client.roles.assignToUser(roleId, { user_id: subjectId, ...body });
        return;
      case 'service-account':
        await this.#client.roles.assignToServiceAccount(roleId, { service_account_id: subjectId, ...body });
        return;
    }
  }

  /**
   * §27.6.1 item 2's `Update`: there is no update endpoint, so this is
   * unassign then assign, and the subject holds NEITHER binding between the
   * two calls. `tenant_scope` is carried across from the server's existing
   * assignment unchanged (dropping it would silently widen an
   * organization-level account's reach, §5.2.3). If the assign half fails,
   * the SDK attempts to re-assign the PREVIOUS binding (same resource, same
   * `inherit`, same `tenant_scope`) and reports both outcomes — this is how
   * the admin console changes the flag (server T22.11b), and a manifest
   * must not be less careful than a form.
   */
  async #rebind(step: Extract<Step, { kind: 'rebind-role' }>, resolved: Resolved): Promise<StepOutcome> {
    const roleId = lookup(resolved.roles, step.role, 'role');
    const subjectId = this.#subjectId(step.subjectKind, step.subject, resolved);

    const removed = await this.#unassignForPlan(step.subjectKind, roleId, subjectId, step.previous.resourceId);
    try {
      await this.#assignExplicit(
        step.subjectKind,
        roleId,
        subjectId,
        step.previous.resourceId,
        step.inherit,
        step.previous.tenantScope,
      );
      return { status: 'updated' };
    } catch (err) {
      // Nothing was removed by this run, so there is nothing to restore.
      if (!removed) {
        return failedOutcome(step, err, '; the previous assignment was already gone; the subject holds no such binding');
      }
      const message = err instanceof Error ? err.message : String(err);
      try {
        await this.#assignExplicit(
          step.subjectKind,
          roleId,
          subjectId,
          step.previous.resourceId,
          step.previous.inherit,
          step.previous.tenantScope,
        );
        return { status: 'rebind-failed', message, restoreSucceeded: true };
      } catch (restoreErr) {
        return {
          status: 'rebind-failed',
          message,
          restoreSucceeded: false,
          restoreMessage: restoreErr instanceof Error ? restoreErr.message : String(restoreErr),
        };
      }
    }
  }
}

/**
 * §27.6.2 item 5: a `409` is that action's failure and exposes its
 * `reason_code`, so a caller branches on it rather than on `message`.
 */
function failedOutcome(
  step: Step,
  err: unknown,
  more = '',
): Extract<StepOutcome, { status: 'failed' }> {
  const reasonCode = err instanceof ConflictError ? err.reasonCode : undefined;
  return {
    status: 'failed',
    message: `${failureMessage(step, err)}${more}`,
    ...(reasonCode === undefined ? {} : { reasonCode }),
  };
}

/**
 * The stated fields of `grant` that differ from the held grant, each with the held and the stated
 * value. Scopes are compared as sets of ids; a scope that does not exist yet differs.
 */
function grantDrift(
  grant: GrantSpec,
  held: models.ResolvedPermissionGrant,
  scopes: Map<string, string>,
): string[] {
  const drift: string[] = [];
  if (grant.effect !== undefined && grant.effect !== held.effect) {
    drift.push(`effect: held ${held.effect}, stated ${grant.effect}`);
  }
  if (grant.scopes !== undefined) {
    const stated = new Set(grant.scopes.map((key) => scopes.get(key)));
    const current = new Set(held.scope_ids);
    if (stated.size !== current.size || [...stated].some((id) => id === undefined || !current.has(id))) {
      drift.push(`scopes: held ${JSON.stringify(held.scope_ids)}, stated ${JSON.stringify(grant.scopes)}`);
    }
  }
  return drift;
}

/**
 * Resolve a manifest key to the id an earlier step recorded.
 *
 * A miss here is an SDK bug, not a user error — validation already rejected
 * dangling references and the plan orders producers before consumers — so it
 * says so rather than blaming the manifest.
 */
function lookup(map: Map<string, string>, key: string, kind: string): string {
  const id = map.get(key);
  if (id === undefined) {
    throw new NetworkError(
      `internal: ${kind} key ${JSON.stringify(key)} was consumed before the step that creates it ran`,
    );
  }
  return id;
}

/** Whether the manifest states any section other than `network`. */
function hasShapeSections(manifest: ManagementManifest): boolean {
  return [
    manifest.resources,
    manifest.permissions,
    manifest.roles,
    manifest.groups,
    manifest.users,
    manifest.serviceAccounts,
  ].some((section) => (section ?? []).length > 0);
}

function lookupVersion(map: Map<string, number>, key: string): number {
  const version = map.get(key);
  if (version === undefined) {
    throw new NetworkError(
      `internal: network segment key ${JSON.stringify(key)} has no version; its segment write did not run`,
    );
  }
  return version;
}

// ---------------------------------------------------------------------------
// The `network` section (CONTRACT.md §27.6.2)
// ---------------------------------------------------------------------------

/** Whether two Filter-Id lists hold the same names, order aside (§27.6.2 item 3). */
function sameSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const left = new Set(a);
  return left.size === new Set(b).size && b.every((name) => left.has(name));
}

/** A stated optional member against a read that may hold `null` or nothing: `null` is "none". */
function sameOptional<T>(stated: T | null, read: T | null | undefined): boolean {
  return (stated ?? null) === (read ?? null);
}

/** `create_segment`: the stated members only, `filter_ids` in the stated order. */
function segmentCreateBody(spec: NetworkSegmentSpec): models.CreateNetworkSegmentRequest {
  const body: models.CreateNetworkSegmentRequest = {
    kind: spec.kind,
    site_key: spec.site,
    name: spec.name,
    vlan_id: spec.vlanId,
  };
  if (spec.filterIds !== undefined) body.filter_ids = [...spec.filterIds];
  if (spec.rank !== undefined && spec.rank !== null) body.rank = spec.rank;
  if (spec.enabled !== undefined) body.enabled = spec.enabled;
  return body;
}

/** Whether any member the segment spec *states* differs from the read (kind, site and name are the key). */
function segmentDrifted(spec: NetworkSegmentSpec, read: models.NetworkSegmentResponse): boolean {
  if (spec.vlanId !== read.vlan_id) return true;
  if (spec.rank !== undefined && !sameOptional(spec.rank, read.rank)) return true;
  if (spec.enabled !== undefined && spec.enabled !== read.enabled) return true;
  if (spec.filterIds !== undefined && !sameSet(spec.filterIds, read.filter_ids)) return true;
  return false;
}

/**
 * `replace_segment`: the **full** replacement built from the read (item 4).
 * Every stated member replaces the read's, every unstated one is carried, a
 * stated `null` is left out, and there is no `kind`, `site_key` or `name`.
 * `version` is the one `plan` read, exactly.
 */
function segmentReplaceBody(
  spec: NetworkSegmentSpec,
  read: models.NetworkSegmentResponse,
): models.ReplaceNetworkSegmentRequest {
  const body: models.ReplaceNetworkSegmentRequest = {
    version: read.version,
    vlan_id: spec.vlanId,
    filter_ids: [...(spec.filterIds ?? read.filter_ids)],
    enabled: spec.enabled ?? read.enabled,
  };
  const rank = spec.rank === undefined ? read.rank : spec.rank;
  if (rank !== undefined && rank !== null) body.rank = rank;
  return body;
}

/** `create_profile`'s `profile`: the stated members; the VLAN is the segment's and is never here. */
function profileCreateInput(spec: NetworkProfileSpec): models.NetworkReplyProfileInput {
  const profile: models.NetworkReplyProfileInput = { session_timeout_secs: spec.sessionTimeoutSecs };
  if (spec.terminationAction != null) profile.termination_action = spec.terminationAction;
  if (spec.idleTimeoutSecs != null) profile.idle_timeout_secs = spec.idleTimeoutSecs;
  if (spec.filterId != null) profile.filter_id = spec.filterId;
  if (spec.serviceType != null) profile.service_type = spec.serviceType;
  return profile;
}

/** Whether any stated member differs from the **effective** profile the read returned (item 3). */
function profileDrifted(spec: NetworkProfileSpec, read: models.NetworkReplyProfile): boolean {
  if (spec.sessionTimeoutSecs !== read.session_timeout_secs) return true;
  if (spec.terminationAction !== undefined && spec.terminationAction !== null
    && spec.terminationAction !== read.termination_action) return true;
  if (spec.idleTimeoutSecs !== undefined && !sameOptional(spec.idleTimeoutSecs, read.idle_timeout_secs)) return true;
  if (spec.filterId !== undefined && !sameOptional(spec.filterId, read.filter_id)) return true;
  if (spec.serviceType !== undefined && !sameOptional(spec.serviceType, read.service_type)) return true;
  return false;
}

const KNOWN_TERMINATION_ACTIONS: readonly string[] = ['default', 'radius_request'];
const KNOWN_SERVICE_TYPES: readonly string[] = ['framed_user'];

/** `plan` refuses, before any write, an `Update` that would re-send an unknown open-enum value of an unstated member. */
function refuseUnknownCarried(
  member: string,
  stated: unknown,
  read: string | null | undefined,
  known: readonly string[],
): void {
  if (stated !== undefined || read == null || known.includes(read)) return;
  throw new ValidationError(
    'manifest.plan',
    400,
    `network profile: ${member} was read as ${JSON.stringify(read)}, a value this SDK does not know, ` +
      `and the manifest does not state it; state ${member} to update this profile (CONTRACT.md §27.6.2 item 4)`,
    [{ field: member, message: `unknown value ${JSON.stringify(read)} on an unstated member` }],
  );
}

/**
 * `replace_profile`'s `profile`: the stated members over the read's. A stated
 * `null` is "none" and the key is left out; an unstated member is carried from
 * the read (a replacement would otherwise clear it), and the carried
 * `session_timeout_secs` is the read's *effective* value, so an `Update` of a
 * clamped profile that does not state its timeout stores the clamped value from
 * then on (§36.3 rule 6).
 */
function profileReplaceInput(
  spec: NetworkProfileSpec,
  read: models.NetworkReplyProfile,
): models.NetworkReplyProfileInput {
  const profile: models.NetworkReplyProfileInput = {
    dictionary: read.dictionary,
    session_timeout_secs: spec.sessionTimeoutSecs,
  };
  // §27.6.2 item 4 (contract 1.62, 1.63): a value the read returned and this SDK does not
  // know is never carried into a replacement; an unstated member holding one is refused.
  refuseUnknownCarried('termination_action', spec.terminationAction, read.termination_action, KNOWN_TERMINATION_ACTIONS);
  refuseUnknownCarried('service_type', spec.serviceType, read.service_type, KNOWN_SERVICE_TYPES);
  const termination = spec.terminationAction === undefined ? read.termination_action : spec.terminationAction;
  if (termination != null) profile.termination_action = termination;
  const idle = spec.idleTimeoutSecs === undefined ? read.idle_timeout_secs : spec.idleTimeoutSecs;
  if (idle != null) profile.idle_timeout_secs = idle;
  const filter = spec.filterId === undefined ? read.filter_id : spec.filterId;
  if (filter != null) profile.filter_id = filter;
  const serviceType = spec.serviceType === undefined ? read.service_type : spec.serviceType;
  if (serviceType != null) profile.service_type = serviceType;
  return profile;
}

/** Every listed assignment, grouped by subject: a subject can hold one role on several scopes. */
function bySubject<T extends { resource_id?: string | null; inherit?: boolean; tenant_scope?: string[] | null }>(
  assignments: T[],
  subjectOf: (assignment: T) => string,
): Map<string, ExistingBinding[]> {
  const out = new Map<string, ExistingBinding[]>();
  for (const a of assignments) {
    const held = out.get(subjectOf(a)) ?? [];
    held.push({
      resourceId: a.resource_id ?? undefined,
      inherit: models.roleAssignmentInherits(a),
      // Carried as absent, never as `[]` (§5.2.3 rule 1).
      tenantScope: a.tenant_scope?.length ? a.tenant_scope : undefined,
    });
    out.set(subjectOf(a), held);
  }
  return out;
}

/**
 * The `tenant_scope` a new assignment of a role carries: the one all the
 * subject's assignments of it have (§27.6.1). Being silent about it must not
 * widen anybody's reach, so differing ones leave no value to carry.
 *
 * @throws ValidationError
 */
function commonTenantScope(held: ExistingBinding[], subjectLabel: string, role: string): string[] | undefined {
  const distinct = new Set(held.map((h) => JSON.stringify(h.tenantScope && [...new Set(h.tenantScope)].sort(byCodeUnit))));
  if (distinct.size > 1) {
    const message =
      `${subjectLabel}, role ${JSON.stringify(role)}: the existing assignments have different ` +
      'tenant_scope values, so there is none to give a new one. Make that assignment with roles.assignTo*';
    throw new ValidationError('manifest.plan', 400, message, [{ field: 'tenant_scope', message }]);
  }
  return held[0]?.tenantScope;
}

/** An assignment's scope in words: the manifest key of a declared resource, else its id. */
function scopeName(resolved: Resolved, resourceId: string | undefined): string {
  if (resourceId === undefined) return 'tenant-wide';
  const key = [...resolved.resources].find(([, id]) => id === resourceId)?.[0];
  return key === undefined ? `on resource ${resourceId}` : `on ${JSON.stringify(key)}`;
}

function failureMessage(step: Step, err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  if (step.kind === 'remove-role') {
    return `${message}; the assignment of role ${JSON.stringify(step.role)} ${step.scope} remains`;
  }
  if (step.kind === 'assign-role' && step.holdsRole && err instanceof ConflictError) {
    return (
      `${message} (holding one role on several scopes needs AXIAM 1.8.0 or later; ` +
      'nothing was unassigned)'
    );
  }
  return message;
}

/**
 * §27.6.1 item 1 / CONTRACT 1.52 N6.5 (C-12): JSON value equality of a
 * resource's whole `metadata` object — never a key-by-key merge, and
 * **independent of key order**. A manifest literal is free to write its
 * metadata object's keys in a different order than the server happens to
 * return them in (there is no contract requiring a particular order, and
 * nothing enforces one); comparing via `JSON.stringify`, as this function
 * used to, drifted on every plan()/apply() for such a manifest even though
 * the value had not changed. Recurses structurally instead: for objects, the
 * same key SET with equal values regardless of order; for arrays, equal
 * length with equal values at each index (array order is significant —
 * `[1, 2]` and `[2, 1]` are different JSON values); everything else by
 * `===`.
 */
function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((v, i) => deepEqual(v, b[i]));
  }
  const aKeys = Object.keys(a as Record<string, unknown>);
  const bKeys = Object.keys(b as Record<string, unknown>);
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every(
    (key) =>
      Object.prototype.hasOwnProperty.call(b, key) &&
      deepEqual((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]),
  );
}
