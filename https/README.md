# `@absolutejs/secure-messaging-federation-https`

Hardened HTTPS transport for `@absolutejs/secure-messaging-federation`.

- Provider discovery is fixed at
  `/.well-known/absolutejs-secure-messaging-federation`.
- Delivery is fixed at the advertised protocol path and never follows redirects.
- The Node/Bun client presents its certificate and key, validates the server CA
  and DNS identity, pins the resolved addresses for the request, and then
  enforces advertised SHA-256 certificate rotation pins. Discovery GETs may race up to 16 addresses with 250 ms staggering. Each POST uses only the first approved address. Prefer a healthy address and reconcile uncertainty through exact durable retry.
- Private, loopback, link-local, metadata-service, and special-use addresses are
  rejected by default. `allow-private` is an explicit development/private-mesh
  mode and must never be enabled for public tenant-controlled domains.
- Strict bounded batches carry only already-signed federation envelopes.

The package does not terminate inbound TLS itself. A server or PaaS gateway must
require and validate client certificates, derive `authenticatedPeerDomain` from
the verified certificate, and pass that identity to
`acceptFederationHttpsRequest`. The function checks it against both the request
origin header and every envelope origin before enqueueing.

This is the stable AbsoluteJS `ABS-FED-HTTPS-2` transport, not a claim of MIMI
wire interoperability. MIMI tracking remains in the revision-pinned adapter.
Address ordering and staggered connection attempts follow the operational model
in [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305.html) without performing a
second DNS lookup or weakening certificate identity checks.

## Timeouts and health

`requestTimeoutMs` bounds the whole request, not only silence on the socket: a
peer that answers a byte at a time can't hold a request open until the size
limit.

Failures carry what `@absolutejs/secure-messaging-federation/health` needs to
classify them:

- a peer's refusal keeps its HTTP status (401 and 403 are credentials, 429 is
  busy, 5xx is down);
- a certificate that doesn't match the pins is `authentication`;
- an address the policy refuses is `policy`;
- a response that breaks the protocol is `invalid`.

When one address reached the peer and was refused while others never connected,
the refusal is reported, not the unreachable addresses.

## Migration to 0.1

Deploy both peers together. Renegotiate ABS-FED-HTTPS-2 and use the v2 messages path. Pass a scoped FederationInbox with persistent transactional deduplication. Bind the authenticated peer certificate and destination to trusted host configuration. The receiver returns status 202 with the exact JSON bytes from acceptFederationHttpsRequest after durable acceptance or an exact duplicate. Forward that body unchanged. Empty responses and mismatching batch digests fail. A receipt confirms inbox acceptance only. For retries reuse the exact ordered signed batch from the journal. Send one receiving scope per batch. Reconcile v1 traffic offline before enabling v2.
