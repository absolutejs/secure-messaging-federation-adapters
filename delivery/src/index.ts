import type {
  DeliveryMessage,
  DeliveryService,
  SecurityMode,
} from "@absolutejs/e2ee";
import {
  FEDERATION_CONTRACT,
  signFederationEnvelope,
  verifyFederationEnvelope,
  watchFederationTransport,
  type SignedFederationEnvelope,
  type FederationEnvelope,
  type FederationLimits,
  type FederationReplayStore,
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

export type FederationDeliveryJournal = {
  durable: true;
  tenantId: string;
  deviceId: string;
  /** Atomically retain the first envelope for key and reject a changed binding. */
  loadOrCreate(
    key: string,
    binding: string,
    create: () => Promise<SignedFederationEnvelope>,
  ): Promise<SignedFederationEnvelope>;
};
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
  readonly replayStore: FederationReplayStore;
  readonly signatureProvider: FederationSignatureProvider;
  readonly transport: FederationTransportAdapter & {
    durableDeduplication: true;
  };
  readonly journal: FederationDeliveryJournal;
}): DeliveryService & { durableDeduplication: true } => {
  const { journal } = input;
  if (
    input.transport?.durableDeduplication !== true ||
    journal?.durable !== true ||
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
    acknowledge: async ({ cursor }) =>
      transport.acknowledge({
        cursor,
        localDomain: input.localDomain,
      }),
    receive: async ({ value: cursor }) => {
      const batch = await transport.receive({
        ...(cursor === undefined ? {} : { cursor }),
        localDomain: input.localDomain,
        maximumMessages: input.maximumMessagesPerReceive,
      });
      if (batch.messages.length > input.maximumMessagesPerReceive)
        throw new Error(
          "Federation transport exceeded the receive batch limit.",
        );
      const messages: DeliveryMessage[] = [];
      for (const signed of batch.messages) {
        const envelope = signed.envelope;
        const inboundSession = await directory.resolveInboundSession({
          originDomain: envelope.originDomain,
          routeId: envelope.routeId,
          sessionId: envelope.sessionId,
        });
        if (inboundSession === undefined)
          throw new Error(
            "Federation session is not configured for this route.",
          );
        requireSession(inboundSession.session, inboundSession.securityMode);
        const verified = await verifyFederationEnvelope({
          limits: input.limits,
          localDomain: input.localDomain,
          now: input.now?.() ?? Date.now(),
          replayStore: input.replayStore,
          session: inboundSession.session,
          signatureProvider: input.signatureProvider,
          signed,
        });
        const route = await directory.resolveVerifiedInboundRoute(verified);
        if (route === undefined)
          throw new Error("Verified federation route is not configured.");
        messages.push(
          Object.freeze({
            bytes: verified.payload,
            conversationId: route.conversationId,
            id: verified.id,
            kind: verified.kind,
            ...(route.recipientDeviceId === undefined
              ? {}
              : { recipientDeviceId: route.recipientDeviceId }),
          }),
        );
      }
      return Object.freeze({
        ...(batch.cursor === undefined ? {} : { cursor: batch.cursor }),
        messages: Object.freeze(messages),
      });
    },
    send: async (messages) => {
      if (messages.length === 0) return;
      const signed = await Promise.all(
        structuredClone(messages).map(async (message) => {
          const route = await directory.resolveOutboundRoute(message);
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
