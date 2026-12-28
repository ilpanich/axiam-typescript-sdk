// UNAUTHENTICATED single-flight-retry wrapper (D-10/D-13, CONTRACT.md §9).
//
// The interceptor (interceptor.ts) is synchronous and never triggers a
// refresh (Pitfall 3). This ASYNC call-site wrapper is where
// UNAUTHENTICATED handling actually lives: on a caught error whose
// `.code === GrpcStatus.UNAUTHENTICATED`, it awaits the session's
// per-instance single-flight refresh guard (`session.refreshGuard` — the
// SAME guard instance the REST transport for this session uses, D-13, but
// NEVER shared with a different session, CR-02), resyncs the interceptor's
// cached-token fast-path via `syncFromJar()`, then retries the call exactly
// once. A second UNAUTHENTICATED (or any other error) maps through
// `mapGrpcStatusToError` and rethrows — no further retry (§9.3).
//
// CONTRACT 1.52 N4.5 (C-12): "Never refreshed, on either transport. A ...
// gRPC UNAUTHENTICATED on the device credential is AuthError, with no
// refresh call." There is no refresh token behind a device credential
// (§6.1 rule 6) — refreshing here would spend a call against an endpoint
// that has nothing to give back, and the retry would fail exactly the same
// way. `session.deviceAccessToken` is checked before entering the guard,
// mirroring `rest/interceptors.ts`'s `isDeviceSession` check on the REST
// side.

import { AuthError, GrpcStatus, mapGrpcStatusToError, type AxiamError } from '../core/index.js';
import type { NodeSession } from '../node/session.js';

interface GrpcServiceErrorLike {
  code?: number;
  message?: string;
}

function isGrpcServiceError(err: unknown): err is GrpcServiceErrorLike {
  return typeof err === 'object' && err !== null && 'code' in err;
}

/**
 * Await `fn()`. On a gRPC UNAUTHENTICATED (16) error, drive the shared
 * single-flight refresh, sync the token cache from the jar, and retry `fn()`
 * exactly once. Any other error (or a second UNAUTHENTICATED) is mapped to
 * an AxiamError via `mapGrpcStatusToError` and rethrown.
 */
export async function callWithRefresh<T>(session: NodeSession, fn: () => Promise<T>): Promise<T> {
  // §9 rule 8: nothing is sent after a logout, and nothing is replayed under a later session.
  if (session.signedOut || session.closed) {
    throw new AuthError('logged out; call login() first');
  }
  // A call without an access token is refused here and not sent (§9): the server refuses every
  // one, with or without a client certificate.
  if (session.bearerToken === undefined && session.tokenManager.cachedAccessToken() === null) {
    throw new AuthError('no access token for this gRPC call: log in first');
  }
  const epoch = session.credentialEpoch;
  const renewals = session.renewals;
  try {
    return await fn();
  } catch (err) {
    const isDeviceSession = session.bearerToken !== undefined;
    if (isGrpcServiceError(err) && err.code === GrpcStatus.UNAUTHENTICATED && !isDeviceSession) {
      session.requireCurrent(epoch);
      // Renewed since the call went out: repeat it with the new token, no second refresh.
      if (renewals === session.renewals) {
        await session.refreshShared();
      }
      session.requireCurrent(epoch);
      await session.tokenManager.syncFromJar();
      try {
        return await fn();
      } catch (retryErr) {
        throw toAxiamError(retryErr);
      }
    }
    throw toAxiamError(err);
  }
}

function toAxiamError(err: unknown): AxiamError | unknown {
  if (isGrpcServiceError(err) && typeof err.code === 'number') {
    return mapGrpcStatusToError(err.code, err.message ?? 'gRPC call failed');
  }
  return err;
}
