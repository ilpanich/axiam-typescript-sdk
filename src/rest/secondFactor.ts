// CONTRACT.md §5.2 rule 4 (contract 1.77): the proof of a second factor, and the optional members a
// change of the caller's own factors and provider links takes beside the current password.

import { Sensitive } from '../core/sensitive.js';
import type { WebauthnAuthenticationResponse } from './webauthnTypes.js';

/**
 * Proof of a second factor the account already has: a code of the authenticator app, or the answer
 * of a passkey or security key to `webauthnStepUpStart`. Every proof works once. The content is
 * not readable and appears in no log or error.
 */
export class SecondFactorProof {
  readonly #members: () => Record<string, unknown>;

  private constructor(members: () => Record<string, unknown>) {
    this.#members = members;
  }

  /** A code of the authenticator app. Not the one the person signed in with: that one is used. */
  static totp(totpCode: Sensitive<string> | string): SecondFactorProof {
    return new SecondFactorProof(() => ({ totp_code: expose(totpCode) }));
  }

  /** The `stateToken` of `webauthnStepUpStart` and the authenticator's answer to its challenge. */
  static passkey(
    stateToken: Sensitive<string> | string,
    response: WebauthnAuthenticationResponse | string,
  ): SecondFactorProof {
    const parsed = typeof response === 'string' ? (JSON.parse(response) as unknown) : response;
    return new SecondFactorProof(() => ({ state_token: expose(stateToken), response: parsed }));
  }

  /** @internal The `factor_proof` member of a request body. Never pass it to a log. */
  toWire(): Record<string, unknown> {
    return this.#members();
  }
}

/** What a change of the caller's own factors takes beside the current password. */
export interface StepUpOptions {
  /** The token of a new sign-in at a linked provider, **instead of** the current password. */
  stepUpToken?: Sensitive<string> | string;
  /** Proof of a second factor the account already has, **beside** the first proof. */
  factorProof?: SecondFactorProof;
}

/** @internal The body members of the proofs given; a proof not given is no member at all. */
export function stepUpMembers(
  currentPassword: Sensitive<string> | string | undefined,
  more: StepUpOptions = {},
): Record<string, unknown> {
  return {
    ...(currentPassword === undefined ? {} : { current_password: expose(currentPassword) }),
    ...(more.stepUpToken === undefined ? {} : { step_up_token: expose(more.stepUpToken) }),
    ...(more.factorProof === undefined ? {} : { factor_proof: more.factorProof.toWire() }),
  };
}

function expose(value: Sensitive<string> | string): string {
  return typeof value === 'string' ? value : value.expose();
}
