// What a guard answers when it finds, while handling a request, that it is
// misconfigured: `500` with a fixed text. The detail is for the application's
// log. (A misconfiguration found when the guard is built throws there.)

import type { ErrorBody } from './authzCore.js';
import type { VerifiableSession } from './verifyCore.js';

/** @internal */
export function misconfiguredBody(): ErrorBody {
  return { error: 'internal_error', message: 'the server is misconfigured' };
}

/** @internal — to the session's logger, or the console when it has none. */
export function recordMisconfiguration(session: VerifiableSession, reason: string): void {
  if (session.logger) {
    session.logger.debug('axiam_sdk.guard', 'guard misconfigured', { reason });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[axiam-sdk] guard misconfigured: ${reason}`);
}
