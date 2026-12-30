// AMQP consumer example — HMAC-verified event handling with a
// caller-supplied Sensitive signing key (CONTRACT.md §8, D-12).
//
// Illustrative/compilable: `consume()` owns the full ack/nack loop and
// verifies every delivery's HMAC-SHA256 signature BEFORE the handler
// closure ever sees the message body — verification failures are
// nacked-without-requeue and never reach this handler. The signing key is
// a required, caller-supplied `Sensitive<Buffer>`; the SDK never fetches it
// from the server.
//
// Run: `npx tsx examples/amqp-consumer.ts` against a reachable RabbitMQ
// broker with AXIAM_AMQP_SIGNING_KEY set (hex-encoded); the compile check
// (`tsc --noEmit -p examples/tsconfig.json`) is the SC#4 gate here, not
// execution.

import { consume, Sensitive } from 'axiam-sdk/amqp';

// §8b: amqps:// only. A plaintext URL is refused before a socket is opened —
// HMAC signing proves who wrote a message, it does not keep the subject,
// resource and action off the wire in cleartext.
const amqpUrl = process.env.AXIAM_AMQP_URL ?? 'amqps://localhost:5671';
const queue = 'axiam.audit.events';
// An unset variable gives an empty key, which `consume` refuses before it connects.
const signingKey = new Sensitive(Buffer.from(process.env.AXIAM_AMQP_SIGNING_KEY ?? '', 'hex'));
// Optional, and the only TLS knob there is: the PEM bundle for a privately
// issued broker certificate (§8b rule 2). Omit it for a publicly issued one.
// There is no option here or anywhere else in this SDK that weakens or
// disables verification (rule 4).
const caCert = process.env.AXIAM_AMQP_CA_PEM;

async function main(): Promise<void> {
  await consume(
    amqpUrl,
    queue,
    signingKey,
    async (event) => {
      // Only a verified event ever reaches this closure — the SDK has
      // already checked the HMAC signature and stripped it from `event`.
      console.log('verified audit event:', event);
    },
    {
      // This consumer's OWN tenant (the tenant whose subkey `signingKey` is):
      // named in every discard event, never read from a message body.
      tenantId: process.env.AXIAM_TENANT_ID ?? '',
      // The ONE type this queue carries. A body with any other signed layout
      // is refused as `malformed`; consuming both types takes two consumers.
      eventType: 'AuditEventMessage',
      ...(caCert ? { tls: { caCert } } : {}),
    },
  );

  console.log(`Consuming from ${queue} — every delivery is HMAC-verified before this handler runs`);
}

main().catch((err: unknown) => {
  // The name only: an error of a broker dial must not put the URL, which holds a password, in a log.
  console.error('the AMQP consumer failed:', err instanceof Error ? err.name : 'unknown error');
  process.exitCode = 1;
});
