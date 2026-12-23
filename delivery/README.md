# `@absolutejs/secure-messaging-federation-delivery`

An adapter from AbsoluteJS secure messaging's `DeliveryService` to an
authenticated, interchangeable federation transport. It carries the actual
protected messaging frame as opaque bytes; it does not replace MLS or decrypt
application content.

## Security boundary

Outbound application routing is converted into a provider-local opaque
`routeId`. Inbound code resolves only a preconfigured session before checking
the remote-domain signature. The application conversation and recipient route
are resolved only after authentication and replay checks succeed.

The selected `strict-e2ee` or `managed-recovery` mode must exactly match the
negotiated federation session. Modes are never inferred or silently downgraded.

Use random, non-semantic conversation and route identifiers. MLS authenticated
data can be visible to a delivery provider even though application plaintext is
encrypted; do not place email addresses, usernames, or other personal data in
identifiers.

## Usage

```ts
import { createFederatedDeliveryService } from "@absolutejs/secure-messaging-federation-delivery";

const delivery = createFederatedDeliveryService({
  directory,
  limits,
  localDomain: "alice.example",
  maximumMessagesPerReceive: 100,
  inbox,
  signatureProvider,
  journal,
  transport,
});
```

Pass `delivery` to `createSecureMessagingClient`. The directory is the policy
boundary: it must return negotiated, unexpired sessions and opaque routes for
the current tenant.

## Health

The bridge wraps its transport with `watchFederationTransport`, so outbound sends show in `federation_transport` from `@absolutejs/secure-messaging-federation/health`. Lookups through your `directory` (usually your database) show in `federation_directory` (federation 0.1.5 or later), so a broken directory fails health instead of hiding behind the transport. Signing, replay and refused envelopes show in that package's other checks, and the bridge failing as a whole shows in `messaging_delivery` from `@absolutejs/secure-messaging/health`.

## Protocol position

This package is an AbsoluteJS bridge, not a claim of independent MIMI
interoperability. Use the revision-pinned MIMI adapter for experiments with the
active Internet-Drafts and the HTTPS adapter for the hardened network hop.

## Historical migration to 0.1

Stop old writers and review pending traffic offline. Supply journal with durable true, verified tenantId and deviceId, and transactional loadOrCreate(key, binding, create). Store the first signed result before sending, preserve bytes and timestamps, reject changed bindings, and return the committed winner on races. Keep fences past every retry. The transport must guarantee durableDeduplication, atomically accepting identical signed envelopes once and rejecting conflicts. A restart must never sign a replacement after a lost acknowledgement. Continue to verify inbound sessions and enforce route permissions. Use the Secure Messaging 0.8 delivery guard at the application boundary.

## Migration to 0.2

Replace replayStore with inbox from createPostgresFederationStore. Supply its journal under the same verified tenantId, deviceId and localDomain. Reconcile old leases and receipts before switching. Keep the original transport deduplication guarantee. Upgrade HTTPS peers together. Receive ignores legacy cursor hints and leases one committed queue batch. Acknowledge the returned cursor with the same device only after committing application work. A failed application commit waits for lease expiry. Require the protected handler ledger for writes. Session and route lookup must consult current permissions on every call. A revoked or mismatched route blocks that conversation. Review pending holds on the server.

## Secure Messaging 0.9

Before switching clients, stop older writers and reconcile outstanding frames offline. Preserve the dispatch journal, review history and exact outbox IDs across upgrades and conversation removal. Isolate durable storage per tenant and device. Use live authorization, verified rejoin and privileged review callbacks. Recover a claim only after confirming the former worker has stopped and all pending writes have drained.

## Secure Messaging 0.10

Stop old clients and reconcile outstanding frames and package claims offline. Preserve the dispatch journal. Verify enrollment for each current device and use fresh packages. Require exact device and enrollment revisions for invitations and replacement. Configure a shared durable directory independently of per-device conversation storage. Block application traffic until revoked members have been removed or replaced. See the Secure Messaging 0.10 migration guide.

## Secure Messaging 0.11

Keep the transactional enrollment and recovery store outside the conversation restore domain. Stop legacy writers and follow the core offline adoption guide. Verify authority continuity against independent evidence before allowing access. If history cannot be reconciled, retire the old scope and require fresh enrollment and invitations.
