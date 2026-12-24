// CONTRACT.md §11.2 rule 13: with no user id the guard refuses without a call.

import { describe, expect, it, vi } from 'vitest';
import { evaluateAccess, type AuthzChecker } from '../../src/middleware/authzCore.js';

describe('an empty subject', () => {
  it.each(['', undefined as unknown as string])('%j is denied without a check or a ticket', async (subject) => {
    const checkAccess = vi.fn();
    const mint = vi.fn();
    const outcome = await evaluateAccess(
      { checkAccess } as unknown as AuthzChecker,
      'read',
      'r',
      subject,
      undefined,
      { mint } as unknown as Parameters<typeof evaluateAccess>[5],
    );
    expect(outcome.kind).toBe('denied');
    expect(checkAccess).not.toHaveBeenCalled();
    expect(mint).not.toHaveBeenCalled();
  });
});
