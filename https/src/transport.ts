import { digestCanonical } from "@absolutejs/secure-messaging-federation";
import { HTTPS_FEDERATION_PROTOCOL } from "./types";
function receipt(digest: string, status: "accepted" | "duplicate") {
  return JSON.stringify({
    protocol: HTTPS_FEDERATION_PROTOCOL,
    digest,
    status,
  });
}
import type {
  FederationTransportAdapter,
  SignedFederationEnvelope,
} from "@absolutejs/secure-messaging-federation";
import {
  decodeFederationHttpsBatch,
  encodeFederationHttpsBatch,
} from "./codec";
import {
  HTTPS_FEDERATION_MESSAGES_PATH,
  type FederationHttpsInbox,
  type FederationHttpsLimits,
  type FederationHttpsPeerDirectory,
  type FederationMutualTlsClient,
} from "./types";

export const createHttpsFederationTransportAdapter = (input: {
  readonly client: FederationMutualTlsClient;
  readonly inbox: FederationHttpsInbox;
  readonly now?: () => number;
  readonly limits: FederationHttpsLimits;
  readonly localDomain: string;
  readonly peers: FederationHttpsPeerDirectory;
}): FederationTransportAdapter & { durableDeduplication: true } => {
  if (
    input.inbox?.durable !== true ||
    input.inbox.localDomain !== input.localDomain
  )
    throw Error("A scoped durable federation inbox is required");
  const clock = input.now ?? Date.now;
  return {
    durableDeduplication: true,
    acknowledge: async ({ cursor, localDomain }) => {
      if (localDomain !== input.localDomain)
        throw new Error(
          "Federation acknowledgement belongs to another domain.",
        );
      await input.inbox.acknowledge(cursor);
    },
    id: "absolutejs.federation-transport.https-mtls",
    receive: async ({ cursor, localDomain, maximumMessages }) => {
      if (localDomain !== input.localDomain)
        throw new Error("Federation receive belongs to another domain.");
      const batch = await input.inbox.lease(maximumMessages);
      return batch
        ? { cursor: batch.cursor, messages: batch.messages }
        : { messages: [] };
    },
    send: async (messages) => {
      const groups = new Map<string, SignedFederationEnvelope[]>();
      for (const message of structuredClone(messages)) {
        if (message.envelope.originDomain !== input.localDomain)
          throw new Error("Federation send contains a foreign origin domain.");
        const group = groups.get(message.envelope.destinationDomain) ?? [];
        group.push(message);
        groups.set(message.envelope.destinationDomain, group);
      }
      for (const [domain, group] of groups) {
        const peer = await input.peers.resolve(domain);
        if (
          group.length > peer.maximumBatchMessages ||
          group.length > input.limits.maximumBatchMessages
        )
          throw new Error("Federation HTTPS peer batch count limit exceeded.");
        const body = encodeFederationHttpsBatch(group, {
          maximumBatchBytes: Math.min(
            peer.maximumBatchBytes,
            input.limits.maximumBatchBytes,
          ),
          maximumBatchMessages: Math.min(
            peer.maximumBatchMessages,
            input.limits.maximumBatchMessages,
          ),
        });
        const digest = await digestCanonical(body);
        const at = clock();
        if (
          peer.domain !== domain ||
          peer.protocol !== HTTPS_FEDERATION_PROTOCOL ||
          peer.messagesPath !== HTTPS_FEDERATION_MESSAGES_PATH ||
          !Number.isSafeInteger(at) ||
          !Number.isSafeInteger(peer.expiresAt) ||
          peer.expiresAt <= at ||
          group.some(
            (m) =>
              !Number.isSafeInteger(m.envelope.expiresAt) ||
              m.envelope.expiresAt <= at,
          )
        )
          throw Error("Federation peer or envelope is no longer valid");
        const response = await input.client.request({
          body,
          headers: {
            accept: "application/json",
            "content-type": "application/absolutejs-federation-batch+json",
            "x-absolutejs-federation-origin": input.localDomain,
          },
          method: "POST",
          path: peer.messagesPath,
          peer,
        });
        const text =
          response.body.length <=
          Math.min(input.limits.maximumResponseBytes, 512)
            ? new TextDecoder("utf-8", { fatal: true }).decode(response.body)
            : "";
        if (
          response.status !== 202 ||
          ![receipt(digest, "accepted"), receipt(digest, "duplicate")].includes(
            text,
          )
        )
          throw Object.assign(
            new Error("Federation HTTPS peer did not accept the batch."),
            // A success response must match this exact batch.
            response.status === 202
              ? { federationFailure: "invalid" }
              : { status: response.status },
          );
      }
    },
  };
};

export type FederationHttpsServerRequest = {
  readonly authenticatedPeerDomain: string;
  readonly body: Uint8Array;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly method: string;
  readonly path: string;
};

export const acceptFederationHttpsRequest = async (input: {
  readonly inbox: Pick<
    FederationHttpsInbox,
    "enqueue" | "durable" | "localDomain"
  >;
  readonly limits: FederationHttpsLimits;
  readonly localDomain: string;
  readonly request: FederationHttpsServerRequest;
}): Promise<{ readonly body: Uint8Array; readonly status: 202 }> => {
  if (
    input.inbox?.durable !== true ||
    input.inbox.localDomain !== input.localDomain
  )
    throw Error("Scoped durable inbox required");
  const request = structuredClone(input.request);
  if (
    request.method !== "POST" ||
    request.path !== HTTPS_FEDERATION_MESSAGES_PATH ||
    request.headers["content-type"]?.split(";", 1)[0]?.trim() !==
      "application/absolutejs-federation-batch+json" ||
    request.headers["x-absolutejs-federation-origin"] !==
      request.authenticatedPeerDomain
  )
    throw new Error("Federation HTTPS request metadata is invalid.");
  const messages = decodeFederationHttpsBatch(request.body, input.limits);
  if (
    messages.some(
      ({ envelope }) =>
        envelope.originDomain !== request.authenticatedPeerDomain ||
        envelope.destinationDomain !== input.localDomain,
    )
  )
    throw new Error("Federation HTTPS batch domain binding is invalid.");
  const digest = await digestCanonical(request.body);
  const outcome = await input.inbox.enqueue({
    authenticatedPeerDomain: request.authenticatedPeerDomain,
    messages,
  });
  if (outcome !== "accepted" && outcome !== "duplicate")
    throw Error("Federation batch was not durably accepted");
  return Object.freeze({
    body: new TextEncoder().encode(receipt(digest, outcome)),
    status: 202,
  });
};
