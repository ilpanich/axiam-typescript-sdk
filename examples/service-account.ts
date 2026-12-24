// How a backend signs itself in before it asks AXIAM for authorization
// decisions: the client-credentials grant of a SERVICE ACCOUNT (§12.1). Shared by
// the resource-server examples.
//
// What the service account needs: a role granting `authz:check_as`, because the
// §11 guards ask about the caller (`subjectId`), not about the service itself.
// Without it every check answers 403 and the guard refuses. An OAuth2 client's
// own token will not do: the authorization endpoints admit users and service
// accounts only.
//
// The grant issues no refresh token and the SDK does not renew it, so this file
// signs in again before expiry. If that keeps failing the token expires and the
// guards refuse: nothing here ever lets a request through.
//
//   AXIAM_SA_CLIENT_ID / AXIAM_SA_CLIENT_SECRET   the service account's credentials

import { createOidcClient, type NodeSession } from 'axiam-sdk/node';

/** Sign `session` in as the service account, and keep it signed in. Throws when it cannot. */
export async function signInServiceAccount(session: NodeSession): Promise<void> {
  const clientId = process.env.AXIAM_SA_CLIENT_ID;
  const clientSecret = process.env.AXIAM_SA_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    throw new Error('set AXIAM_SA_CLIENT_ID and AXIAM_SA_CLIENT_SECRET');
  }
  const oidc = createOidcClient(session, { clientId, clientSecret });
  // A service account registers no scopes, so none is requested.
  const signIn = () => oidc.loginClientCredentials({ adoptAsCredential: true });
  const renewIn = (seconds: number): void => {
    setTimeout(() => {
      signIn().then(
        (tokens) => renewIn(tokens.expiresIn * 0.8),
        (err: unknown) => {
          console.error('service account sign-in failed, retrying:', (err as Error).message);
          renewIn(30);
        },
      );
    }, seconds * 1000).unref();
  };
  renewIn((await signIn()).expiresIn * 0.8);
}
