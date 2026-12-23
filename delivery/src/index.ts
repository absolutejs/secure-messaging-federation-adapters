import type {
  DeliveryMessage,
  DeliveryService,
  SecurityMode,
} from "@absolutejs/e2ee";
import {
  FEDERATION_CONTRACT,
  signFederationEnvelope,
  authenticateFederationEnvelope,
  watchFederationTransport,
  type SignedFederationEnvelope,
  type FederationEnvelope,
  type FederationLimits,
  type FederationInbox,
  type FederationJournal,
  type FederationSession,
  type FederationSignatureProvider,
  type FederationTransportAdapter,
} from "@absolutejs/secure-messaging-federation";
import { watchFederationCalls } from "@absolutejs/secure-messaging-federation/health";

export const SECURE_MESSAGING_FEDERATION_CONTENT_TYPE =
  "application/absolute-secure-message" as const;

export type FederationDeliveryOutboundRoute = {
  readonly expiresAt: number;
  readonly routeId: string;
  readonly securityMode: SecurityMode;
  readonly session: FederationSession;
};

export type FederationDeliveryInboundSession = {
  readonly securityMode: SecurityMode;
  readonly session: FederationSession;
};

export type FederationDeliveryInboundRoute = {
  readonly conversationId: string;
  readonly recipientDeviceId?: string;
};

export type FederationDeliveryDirectory = {
  /** Resolve only preconfigured opaque IDs. This runs before signature verification. */
  readonly resolveInboundSession: (input: {
    readonly originDomain: string;
    readonly routeId: string;
    readonly sessionId: string;
  }) => Promise<FederationDeliveryInboundSession | undefined>;
  /** Resolve application routing only after the envelope signature verifies. */
  readonly resolveVerifiedInboundRoute: (
    envelope: FederationEnvelope,
  ) => Promise<FederationDeliveryInboundRoute | undefined>;
  readonly resolveOutboundRoute: (
    message: DeliveryMessage,
  ) => Promise<FederationDeliveryOutboundRoute | undefined>;
};

const requireSession = (
  session: FederationSession,
  securityMode: SecurityMode,
): void => {
  if (
    session.profile.security.mode !== securityMode ||
    !session.profile.contentTypes.includes(
      SECURE_MESSAGING_FEDERATION_CONTENT_TYPE,
    )
  )
    throw new Error(
      "Federation session does not match secure messaging mode or content type.",
    );
};

export type FederationDeliveryJournal = FederationJournal;
const digest = async (bytes: Uint8Array) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
export const createFederatedDeliveryService = (input: {
  readonly directory: FederationDeliveryDirectory;
  readonly limits: FederationLimits;
  readonly localDomain: string;
  readonly maximumMessagesPerReceive: number;
  readonly now?: () => number;
  readonly inbox: FederationInbox;
  readonly signatureProvider: FederationSignatureProvider;
  readonly transport: FederationTransportAdapter & {
    durableDeduplication: true;
  };
  readonly journal: FederationDeliveryJournal;
}): DeliveryService & { durableDeduplication: true } => {
  const { journal, inbox } = input;
  if (
    input.transport?.durableDeduplication !== true ||
    journal?.durable !== true ||
    inbox?.durable !== true ||
    inbox.tenantId !== journal.tenantId ||
    inbox.deviceId !== journal.deviceId ||
    inbox.localDomain !== input.localDomain ||
    journal.localDomain !== input.localDomain ||
    !Number.isSafeInteger(input.maximumMessagesPerReceive) ||
    input.maximumMessagesPerReceive < 1 ||
    input.maximumMessagesPerReceive > input.limits.maximumMessagesPerBatch ||
    [
      inbox.acknowledge,
      inbox.lease,
      inbox.assertCurrent,
      inbox.quarantine,
    ].some((f) => typeof f !== "function") ||
    !journal.tenantId?.trim() ||
    !journal.deviceId?.trim() ||
    typeof journal.loadOrCreate !== "function"
  )
    throw Error("Durable delivery required");
  const scope = [journal.tenantId, journal.deviceId, input.localDomain];

  // Recorded for @absolutejs/secure-messaging-federation/health.
  const transport = watchFederationTransport(input.transport);
  // The app's own route and session lookups (usually its database), so a
  // broken directory isn't mistaken for a peer that stopped answering.
  const directory = watchFederationCalls("directory", input.directory);
  return {
    durableDeduplication: true,
    acknowledge: async ({ cursor, deviceId }) => {
      if (deviceId !== journal.deviceId)
        throw Error("Federation device mismatch");
      await inbox.acknowledge(cursor);
    },
    receive: async ({ deviceId }) => {
      if (deviceId !== journal.deviceId)
        throw Error("Federation device mismatch");
      const batch = structuredClone(
        await inbox.lease(input.maximumMessagesPerReceive),
      );
      if (!batch) return { messages: [] };
      if (
        !batch.cursor ||
        !batch.messages.length ||
        batch.messages.length > input.maximumMessagesPerReceive
      )
        throw Error("Invalid leased batch");
      const messages: DeliveryMessage[] = [];
      const clock = () => input.now?.() ?? Date.now();
      for (const [index, signed] of batch.messages.entries()) {
        const envelope = signed.envelope;
        let reason: "expired" | "revoked" | "invalid" = "revoked";
        try {
          const resolve = () =>
            directory.resolveInboundSession({
              originDomain: envelope.originDomain,
              routeId: envelope.routeId,
              sessionId: envelope.sessionId,
            });
          const inbound = await resolve();
          if (!inbound) throw Error();
          requireSession(inbound.session, inbound.securityMode);
          reason = "invalid";
          const verified = await authenticateFederationEnvelope({
            limits: input.limits,
            localDomain: input.localDomain,
            now: clock(),
            session: inbound.session,
            signatureProvider: input.signatureProvider,
            signed,
          });
          reason = "revoked";
          const route = await directory.resolveVerifiedInboundRoute(
            structuredClone(verified),
          );
          if (
            !route ||
            route.conversationId !== batch.conversationId ||
            (route.recipientDeviceId !== undefined &&
              route.recipientDeviceId !== deviceId)
          )
            throw Error();
          const current = await resolve();
          if (
            !current ||
            current.securityMode !== inbound.securityMode ||
            current.session.sessionId !== envelope.sessionId ||
            current.session.transcriptHash !== envelope.transcriptHash ||
            current.session.expiresAt < envelope.expiresAt ||
            current.session.initiatorDomain !==
              inbound.session.initiatorDomain ||
            current.session.responderDomain !== inbound.session.responderDomain
          )
            throw Error();
          requireSession(current.session, current.securityMode);
          messages.push({
            bytes: verified.payload,
            conversationId: batch.conversationId,
            id: verified.id,
            kind: verified.kind,
            ...(route.recipientDeviceId === undefined
              ? {}
              : { recipientDeviceId: route.recipientDeviceId }),
          });
        } catch {
          if (envelope.expiresAt <= clock()) reason = "expired";
          await inbox.quarantine(batch.cursor, reason, index);
          throw Error(
            reason === "invalid"
              ? "Federation signature or envelope invalid"
              : "Federation delivery quarantined",
          );
        }
      }
      await inbox.assertCurrent(batch.cursor);
      const at = clock(),
        expired = batch.messages.findIndex(
          (s) => !Number.isSafeInteger(at) || s.envelope.expiresAt <= at,
        );
      if (expired >= 0) {
        await inbox.quarantine(batch.cursor, "expired", expired);
        throw Error("Expired federation batch");
      }
      return { cursor: batch.cursor, messages };
    },
    send: async (messages) => {
      if (messages.length === 0) return;
      if (messages.length > input.limits.maximumMessagesPerBatch)
        throw Error("Federation batch too large");
      const originals = structuredClone(messages);
      const signed = await Promise.all(
        originals.map(async (message) => {
          const route = await directory.resolveOutboundRoute(
            structuredClone(message),
          );
          if (route === undefined)
            throw new Error(
              "Federation route is not configured for the message.",
            );
          requireSession(route.session, route.securityMode);
          const envelope = {
            contract: FEDERATION_CONTRACT,
            createdAt: input.now?.() ?? Date.now(),
            destinationDomain:
              route.session.initiatorDomain === input.localDomain
                ? route.session.responderDomain
                : route.session.initiatorDomain,
            expiresAt: route.expiresAt,
            id: message.id,
            kind: message.kind,
            originDomain: input.localDomain,
            payload: message.bytes,
            routeId: route.routeId,
            sessionId: route.session.sessionId,
            transcriptHash: route.session.transcriptHash,
          } as const;
          const key = JSON.stringify([
            ...scope,
            message.conversationId,
            message.id,
          ]);
          const bind = async (e: FederationEnvelope) =>
            JSON.stringify([
              message.recipientDeviceId ?? null,
              route.securityMode,
              e.contract,
              e.destinationDomain,
              e.id,
              e.kind,
              e.originDomain,
              e.routeId,
              e.sessionId,
              e.transcriptHash,
              await digest(e.payload),
            ]);
          const binding = await bind(envelope);
          const saved = structuredClone(
            await journal.loadOrCreate(key, binding, () =>
              signFederationEnvelope({
                envelope,
                limits: input.limits,
                localDomain: input.localDomain,
                now: input.now?.() ?? Date.now(),
                session: route.session,
                signatureProvider: input.signatureProvider,
              }),
            ),
          );
          if (
            (await bind(saved.envelope)) !== binding ||
            saved.envelope.expiresAt > route.expiresAt
          )
            throw Error("Conflicting federation retry");
          return saved;
        }),
      );
      for (const [i, { envelope: e }] of signed.entries()) {
        const route = await directory.resolveOutboundRoute(
          structuredClone(originals[i]!),
        );
        if (
          !route ||
          route.routeId !== e.routeId ||
          route.session.sessionId !== e.sessionId ||
          route.session.transcriptHash !== e.transcriptHash ||
          !(route.expiresAt >= e.expiresAt) ||
          !(route.session.expiresAt >= e.expiresAt) ||
          ![
            route.session.initiatorDomain,
            route.session.responderDomain,
          ].includes(e.destinationDomain) ||
          ![
            route.session.initiatorDomain,
            route.session.responderDomain,
          ].includes(e.originDomain)
        )
          throw Error("Federation route no longer authorized");
        requireSession(route.session, route.securityMode);
      }
      const at = input.now?.() ?? Date.now();
      if (
        !Number.isSafeInteger(at) ||
        signed.some(
          ({ envelope: e }) =>
            !Number.isSafeInteger(e.expiresAt) || e.expiresAt <= at,
        )
      )
        throw Error("Expired federation delivery");
      await transport.send(signed);
    },
  };
};

export { manifest } from "./manifest";
