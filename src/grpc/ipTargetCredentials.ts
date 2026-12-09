// Secure gRPC channel credentials for an IP-literal target (issue #183).
//
// grpc-js (through 1.14.7) sets the TLS ServerName to the target host for every
// secure credential type, IP addresses included. RFC 6066 §3 forbids a literal
// IP address in SNI, and Node 26 enforces it: `tls.connect` throws
// ERR_INVALID_ARG_VALUE, so a channel to `https://10.0.0.5:50051` never leaves
// TRANSIENT_FAILURE (Node 22 only warned). grpc-js offers no option to leave
// the ServerName out, so for an IP target the SDK dials TLS itself, with what
// grpc-js would pass minus `servername`.
//
// Verification stays strict (§6): Node checks the certificate against the IP
// (`checkServerIdentity(host, cert)`, i.e. the certificate's IP SANs) whenever
// no ServerName is set, and an unauthorized peer is refused just as grpc-js
// refuses it. Hostname targets do not come here: they keep grpc-js's own
// `createFromSecureContext` credentials unchanged.

import { isIP } from 'node:net';
import type { Socket } from 'node:net';
import { connect, type ConnectionOptions, type SecureContext } from 'node:tls';
import * as grpc from '@grpc/grpc-js';

type SecureConnector = grpc.experimental.SecureConnector;
type SecureConnectResult = grpc.experimental.SecureConnectResult;

/** The host of a `baseUrl` as a socket address: IPv6 without its brackets. */
export function targetHost(baseUrl: string): string {
  const { hostname } = new URL(baseUrl);
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

/** Whether `baseUrl` names its host by an IPv4 or IPv6 literal. */
export function isIpTarget(baseUrl: string): boolean {
  return isIP(targetHost(baseUrl)) !== 0;
}

/**
 * `ChannelCredentials` for a TLS channel to an IP address: grpc-js's secure
 * credentials minus the ServerName. Server verification is unchanged: Node
 * checks the certificate's IP SANs against `host`, and an unauthorized peer is
 * refused.
 *
 * @internal
 */
export class IpTargetChannelCredentials extends grpc.ChannelCredentials {
  readonly #secureContext: SecureContext;
  readonly #host: string;

  constructor(secureContext: SecureContext, host: string) {
    super();
    if (isIP(host) === 0) throw new Error(`IpTargetChannelCredentials needs an IP address, not "${host}"`);
    this.#secureContext = secureContext;
    this.#host = host;
  }

  _isSecure(): boolean {
    return true;
  }

  _equals(other: grpc.ChannelCredentials): boolean {
    return (
      this === other ||
      (other instanceof IpTargetChannelCredentials &&
        other.#secureContext === this.#secureContext &&
        other.#host === this.#host)
    );
  }

  _createSecureConnector(
    _channelTarget: grpc.experimental.GrpcUri,
    _options: grpc.ChannelOptions,
    callCredentials?: grpc.CallCredentials,
  ): SecureConnector {
    // No `servername`: Node then verifies the certificate against `host`.
    const options: ConnectionOptions = {
      secureContext: this.#secureContext,
      host: this.#host,
      ALPNProtocols: ['h2'],
    };
    return new IpTargetConnector(options, callCredentials ?? grpc.credentials.createEmpty());
  }
}

class IpTargetConnector implements SecureConnector {
  readonly #options: ConnectionOptions;
  readonly #callCredentials: grpc.CallCredentials;

  constructor(options: ConnectionOptions, callCredentials: grpc.CallCredentials) {
    this.#options = options;
    this.#callCredentials = callCredentials;
  }

  connect(socket: Socket): Promise<SecureConnectResult> {
    return new Promise((resolve, reject) => {
      const tlsSocket = connect({ ...this.#options, socket }, () => {
        // As grpc-js: never hand an unverified socket to the channel.
        if (!tlsSocket.authorized) {
          reject(tlsSocket.authorizationError);
          return;
        }
        resolve({ socket: tlsSocket, secure: true });
      });
      tlsSocket.on('error', reject);
    });
  }

  waitForReady(): Promise<void> {
    return Promise.resolve();
  }

  getCallCredentials(): grpc.CallCredentials {
    return this.#callCredentials;
  }

  destroy(): void {}
}
