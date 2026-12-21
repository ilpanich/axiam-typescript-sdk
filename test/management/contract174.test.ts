// Contract 1.74 (§27.16, §34.18) — the management side of the 2026-12-16
// security-audit remediation: role sources, the own-account step-up on
// `users.update` / `delete_mfa_method` / `reset_mfa`, the legacy OIDC link
// pair, and account-lock reports.
//
// Fixture passwords are generated at run time; none is a literal.

import { http, HttpResponse } from 'msw';
import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';

import { AuthError } from '../../src/core/index.js';
import { Sensitive } from '../../src/core/sensitive.js';
import type { UpdateUserRequest } from '../../src/management/models.js';
import { BASE_URL, EXAMPLE_ID, managementClient, mockServer } from '../managementSupport.js';
import { assertNoFragment, freshSecret, renderings } from '../redaction.js';

interface Seen {
  method: string;
  path: string;
  query: string;
  contentType: string | null;
  text: string;
}

function record(method: 'get' | 'post' | 'put' | 'delete', path: string, status: number, body?: unknown): Seen[] {
  const seen: Seen[] = [];
  mockServer().use(
    http[method](`${BASE_URL}${path}`, async ({ request }) => {
      const url = new URL(request.url);
      seen.push({
        method: request.method,
        path: url.pathname,
        query: url.search.replace(/^\?/, ''),
        contentType: request.headers.get('content-type'),
        text: await request.text(),
      });
      return body === undefined
        ? new HttpResponse(null, { status })
        : HttpResponse.json(body as Record<string, unknown>, { status });
    }),
  );
  return seen;
}

/** Counts `/auth/refresh` calls (and lets them succeed) — the §9 guard's footprint. */
function countRefreshes(): { count: number } {
  const counter = { count: 0 };
  mockServer().use(
    http.post(`${BASE_URL}/api/v1/auth/refresh`, () => {
      counter.count += 1;
      return HttpResponse.json({});
    }),
  );
  return counter;
}

const role = {
  id: '66666666-6666-4666-8666-666666666666',
  tenant_id: '22222222-2222-4222-8222-222222222222',
  name: 'editor',
  description: 'edits',
  is_global: false,
  created_at: '2026-12-21T00:00:00Z',
  updated_at: '2026-12-21T00:00:00Z',
};

describe('§27.16 (a) — users.list_roles answers UserRoleAssignment', () => {
  it('decodes a direct row, a group row with and without the group, and an unknown source', async () => {
    const groupId = '77777777-7777-4777-8777-777777777777';
    record('get', `/api/v1/users/${EXAMPLE_ID}/roles`, 200, [
      { role, resource_id: null, source: 'direct' },
      { role, source: 'group', group_id: groupId, group_name: 'editors' },
      { role, source: 'group', group_id: null, group_name: null },
      { role, source: 'via_federation' },
    ]);
    const rows = await managementClient().users.listRoles(EXAMPLE_ID);
    expect(rows).toHaveLength(4);
    expect(rows[0]).toMatchObject({ source: 'direct', role: { name: 'editor' } });
    expect(rows[0].group_id).toBeUndefined();
    expect(rows[1]).toMatchObject({ source: 'group', group_id: groupId, group_name: 'editors' });
    expect(rows[2]).toMatchObject({ source: 'group', group_id: null, group_name: null });
    // An open enumeration: the unknown value is surfaced as itself.
    expect(rows[3].source).toBe('via_federation');
  });
});

describe('§27.16 (b) — users.update carries current_password', () => {
  it('sends it when given, omits it when not, and never renders it', async () => {
    const password = freshSecret();
    const seen = record('put', `/api/v1/users/${EXAMPLE_ID}`, 200, { id: EXAMPLE_ID });
    const withPassword: UpdateUserRequest = { email: 'new@example.test', current_password: new Sensitive(password) };
    await managementClient().users.update(EXAMPLE_ID, withPassword);
    await managementClient().users.update(EXAMPLE_ID, { username: 'renamed' });

    expect(JSON.parse(seen[0].text)).toEqual({ email: 'new@example.test', current_password: password });
    expect(JSON.parse(seen[1].text)).toEqual({ username: 'renamed' });
    expect(seen[1].text).not.toContain('current_password');
    // The request object a caller would log.
    assertNoFragment(renderings(withPassword) + inspect(withPassword, { depth: 10, showHidden: true }), password, 'UpdateUserRequest');
  });

  it('a 401 on a request carrying it is AuthError, without a refresh or a second attempt', async () => {
    const seen = record('put', `/api/v1/users/${EXAMPLE_ID}`, 401, { message: 'invalid credentials' });
    const refreshes = countRefreshes();
    const err = await managementClient()
      .users.update(EXAMPLE_ID, { email: 'n@example.test', current_password: new Sensitive(freshSecret()) })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AuthError);
    expect(seen).toHaveLength(1);
    expect(refreshes.count).toBe(0);
  });

  it('a 401 on an update without it still enters the §9 guard', async () => {
    let calls = 0;
    mockServer().use(
      http.put(`${BASE_URL}/api/v1/users/${EXAMPLE_ID}`, () => {
        calls += 1;
        return calls === 1 ? HttpResponse.json({}, { status: 401 }) : HttpResponse.json({ id: EXAMPLE_ID });
      }),
    );
    const refreshes = countRefreshes();
    await managementClient().users.update(EXAMPLE_ID, { username: 'x' });
    expect(refreshes.count).toBe(1);
    expect(calls).toBe(2);
  });
});

describe('§27.16 (d) — delete_mfa_method and reset_mfa take an optional step-up body', () => {
  const METHOD_ID = '88888888-8888-4888-8888-888888888888';
  const cases = [
    {
      name: 'users.delete_mfa_method',
      method: 'delete' as const,
      path: `/api/v1/users/${EXAMPLE_ID}/mfa-methods/${METHOD_ID}`,
      call: (pw?: Sensitive<string>) => managementClient().users.deleteMfaMethod(EXAMPLE_ID, METHOD_ID, pw),
    },
    {
      name: 'users.reset_mfa',
      method: 'post' as const,
      path: `/api/v1/users/${EXAMPLE_ID}/reset-mfa`,
      call: (pw?: Sensitive<string>) => managementClient().users.resetMfa(EXAMPLE_ID, pw),
    },
  ];

  for (const c of cases) {
    it(`${c.name}: exactly {"current_password": …} when given`, async () => {
      const password = freshSecret();
      const seen = record(c.method, c.path, 204);
      await c.call(new Sensitive(password));
      expect(seen).toHaveLength(1);
      expect(JSON.parse(seen[0].text)).toEqual({ current_password: password });
      expect(seen[0].contentType).toMatch(/^application\/json/);
    });

    it(`${c.name}: no body and no Content-Type when not given`, async () => {
      const seen = record(c.method, c.path, 204);
      await c.call();
      expect(seen).toHaveLength(1);
      expect(seen[0].text).toBe('');
      expect(seen[0].contentType).toBeNull();
    });

    it(`${c.name}: a 401 with the password is not replayed by the §9 guard`, async () => {
      const seen = record(c.method, c.path, 401, { message: 'invalid credentials' });
      const refreshes = countRefreshes();
      await expect(c.call(new Sensitive(freshSecret()))).rejects.toBeInstanceOf(AuthError);
      expect(seen).toHaveLength(1);
      expect(refreshes.count).toBe(0);
    });
  }
});

describe('§27.16 (f) — the legacy OIDC link pair', () => {
  it('oidc_authorize wraps current_password and decodes the server-generated state', async () => {
    const password = freshSecret();
    const seen = record('post', '/api/v1/federation/oidc/authorize', 200, {
      url: 'https://idp.example/authorize?state=srv-state',
      state: 'srv-state',
    });
    const request = {
      config_id: EXAMPLE_ID,
      nonce: 'ignored',
      redirect_uri: 'https://console.example.test/cb',
      current_password: new Sensitive(password),
    };
    const answer = await managementClient().federation.oidcAuthorize(request);
    expect(answer.state).toBe('srv-state');
    const sent = JSON.parse(seen[0].text) as Record<string, unknown>;
    expect(sent.current_password).toBe(password);
    expect(sent).not.toHaveProperty('state');
    assertNoFragment(renderings(request), password, 'OidcAuthorizeRequest');
  });

  it('oidc_callback decodes external_account', async () => {
    record('post', '/api/v1/federation/oidc/callback', 200, {
      federation_link_id: EXAMPLE_ID,
      user_id: EXAMPLE_ID,
      newly_provisioned: false,
      external_account: '…wxyz',
    });
    const answer = await managementClient().federation.oidcCallback({
      code: 'c',
      config_id: EXAMPLE_ID,
      state: 'srv-state',
    } as Parameters<ReturnType<typeof managementClient>['federation']['oidcCallback']>[0]);
    expect(answer.external_account).toBe('…wxyz');
    expect(answer.newly_provisioned).toBe(false);
  });
});

describe('§27.16 (b), (c) — account-lock reports', () => {
  const REPORT_ID = '99999999-9999-4999-8999-999999999999';
  const report = (over: Record<string, unknown> = {}) => ({
    id: REPORT_ID,
    tenant_id: '22222222-2222-4222-8222-222222222222',
    user_id: EXAMPLE_ID,
    change_id: EXAMPLE_ID,
    old_email: 'old@example.test',
    new_email: 'new@example.test',
    changed_at: '2026-12-20T00:00:00Z',
    reported_at: '2026-12-20T01:00:00Z',
    status: 'open',
    previous_address_restored: true,
    lock_incomplete: false,
    ...over,
  });

  it('resolve_lock_report sends outcome and the note, and decodes UnlockResponse', async () => {
    const seen = record('post', `/api/v1/account-lock-reports/${REPORT_ID}/unlock`, 200, {
      report: report({ status: 'resolved', outcome: 'restore_previous', resolution_note: 'called the user' }),
      account_status: 'Active',
      password_reset_sent: true,
    });
    const answer = await managementClient().users.resolveLockReport(REPORT_ID, {
      outcome: 'restore_previous',
      resolution_note: 'called the user',
    });
    expect(JSON.parse(seen[0].text)).toEqual({ outcome: 'restore_previous', resolution_note: 'called the user' });
    expect(answer.password_reset_sent).toBe(true);
    expect(answer.account_status).toBe('Active');
    expect(answer.report.outcome).toBe('restore_previous');
  });

  it('an unknown outcome or status decodes openly; list passes status as a query parameter', async () => {
    const seen = record('get', '/api/v1/account-lock-reports', 200, {
      items: [report({ status: 'escalated', outcome: 'handed_to_security' })],
      total: 1,
      offset: 0,
      limit: 50,
    });
    const page = await managementClient().users.listLockReports('open', { limit: 50 });
    expect(page.items[0].status).toBe('escalated');
    expect(page.items[0].outcome).toBe('handed_to_security');
    expect(new URLSearchParams(seen[0].query).get('status')).toBe('open');
  });
});
