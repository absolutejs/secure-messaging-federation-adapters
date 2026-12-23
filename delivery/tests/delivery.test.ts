import {
  createMessagingDirectory,
  createSyntheticEnrollmentStore,
} from "@absolutejs/secure-messaging";
import { capture } from "./capture";
import type { FederationDeliveryJournal } from "../src";
function fixtureJournal(
  localDomain = "alice.example",
): FederationDeliveryJournal {
  const entries = new Map<
    string,
    { binding: string; value: SignedFederationEnvelope }
  >();
  return {
    tenantId: "test",
    localDomain,
    deviceId: localDomain === "alice.example" ? "alice-phone" : "bob-laptop",
    durable: true,
    async loadOrCreate(key, binding, create) {
      const value = entries.get(key)?.value ?? (await create());
      if (!entries.has(key)) entries.set(key, { binding, value });
      const entry = entries.get(key)!;
      if (entry.binding !== binding) throw Error("changed");
      return entry.value;
    },
  };
}
import type {
  FederationLimits,
  FederationInbox,
  FederationSession,
  FederationSignatureProvider,
  FederationTransportAdapter,
  SignedFederationEnvelope,
} from "@absolutejs/secure-messaging-federation";
import {
  clearFederationHealthLog,
  createFederationHealthChecks,
} from "@absolutejs/secure-messaging-federation/health";
import { expect, test } from "bun:test";
import {
  createFederatedDeliveryService,
  SECURE_MESSAGING_FEDERATION_CONTENT_TYPE,
  type FederationDeliveryDirectory,
} from "../src";

const now = 1_800_000_000_000;
const limits: FederationLimits = {
  maximumClockSkewMs: 1_000,
  maximumFrameBytes: 1_000_000,
  maximumMessagesPerBatch: 10,
  maximumOfferTtlMs: 60_000,
  maximumTtlMs: 60_000,
};
const session: FederationSession = {
  expiresAt: now + 60_000,
  initiatorDomain: "alice.example",
  profile: {
    contentTypes: [SECURE_MESSAGING_FEDERATION_CONTENT_TYPE],
    e2eeProtocol: "MLS-1.0",
    features: [],
    federationProtocol: "ABS-FED-HTTPS-1",
    id: "absolute-mls",
    maximumFrameBytes: 1_000_000,
    revision: "1",
    security: { mode: "strict-e2ee" },
  },
  responderDomain: "bob.example",
  sessionId: "session-1",
  transcriptHash: "transcript-1",
};

const equal = (left: Uint8Array, right: Uint8Array): boolean =>
  left.length === right.length &&
  left.every((value, index) => value === right[index]);

const signatures: FederationSignatureProvider = {
  id: "test-signatures",
  sign: async ({ payload }) => ({
    algorithm: "TEST",
    keyId: "key-1",
    signature: payload.slice(),
  }),
  verify: async ({ payload, signature }) => equal(payload, signature.signature),
};

const network = () => {
  const queues = new Map<string, SignedFederationEnvelope[]>();
  const transport = (localDomain: string): FederationTransportAdapter => ({
    id: `memory:${localDomain}`,
    acknowledge: async ({ cursor }) => {
      if (cursor !== `cursor:${localDomain}`) throw new Error("Bad cursor.");
      queues.set(localDomain, []);
    },
    receive: async ({ maximumMessages }) => ({
      cursor: `cursor:${localDomain}`,
      messages: (queues.get(localDomain) ?? []).slice(0, maximumMessages),
    }),
    send: async (messages) => {
      for (const signed of messages) {
        const destination = signed.envelope.destinationDomain;
        queues.set(destination, [...(queues.get(destination) ?? []), signed]);
      }
    },
  });
  return { queues, transport };
};

const fixtureInbox = (
  memory: ReturnType<typeof network>,
  localDomain: string,
): FederationInbox => {
  const delivery = memory.transport(localDomain);
  let active: string | undefined;
  return {
    ...fixtureJournal(localDomain),
    enqueue: async () => "accepted",
    lease: async (maximum) => {
      if (active) return;
      const b = await delivery.receive({
        localDomain,
        maximumMessages: maximum,
      });
      if (!b.messages.length) return;
      active = b.cursor!;
      return {
        conversationId: "c_7gsC1fWaQWqvPYxV",
        cursor: active,
        messages: b.messages,
      };
    },
    assertCurrent: async (cursor) => {
      if (cursor !== active) throw Error("stale");
    },
    quarantine: async () => {},
    acknowledge: async (cursor) => {
      if (cursor !== active) throw Error("stale");
      await delivery.acknowledge({ cursor, localDomain });
      active = undefined;
    },
  };
};
const directory = (
  localDomain: string,
  remoteDeviceId: string,
  events: string[],
): FederationDeliveryDirectory => ({
  resolveInboundSession: async () => {
    events.push("session");
    return { securityMode: "strict-e2ee", session };
  },
  resolveVerifiedInboundRoute: async () => {
    events.push("route");
    return {
      conversationId: "c_7gsC1fWaQWqvPYxV",
      recipientDeviceId:
        localDomain === "alice.example" ? "alice-phone" : "bob-laptop",
    };
  },
  resolveOutboundRoute: async () => ({
    expiresAt: now + 30_000,
    routeId: remoteDeviceId,
    securityMode: "strict-e2ee",
    session,
  }),
});

const hex = (bytes: Uint8Array): string =>
  [...bytes].map((value) => value.toString(16).padStart(2, "0")).join("");

const authenticationService = (): AuthenticationService => {
  const bindings = new Map<string, string>();
  let sequence = 0;
  return {
    issueDeviceCredential: async ({ deviceId, identityId, publicKey }) => {
      const bytes = new TextEncoder().encode(`credential-${sequence++}`);
      bindings.set(hex(bytes), hex(publicKey));
      return {
        bytes,
        deviceId,
        expiresAt: Date.now() + 60_000,
        identityId,
        issuedAt: Date.now(),
      };
    },
    sameIdentity: async (left, right) => left.identityId === right.identityId,
    validateDeviceCredential: async ({ credential, publicKey }) => ({
      identityId: credential.identityId,
      status:
        bindings.get(hex(credential.bytes)) === hex(publicKey)
          ? "valid"
          : "invalid",
    }),
  };
};

const stateProtection = async (): Promise<MlsStateProtection> => {
  const key = await crypto.subtle.generateKey(
    { length: 256, name: "AES-GCM" },
    false,
    ["decrypt", "encrypt"],
  );
  return {
    open: async ({ sealedState }) =>
      new Uint8Array(
        await crypto.subtle.decrypt(
          { iv: sealedState.slice(0, 12), name: "AES-GCM" },
          key,
          sealedState.slice(12),
        ),
      ),
    seal: async ({ state }) => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
          { iv, name: "AES-GCM" },
          key,
          Uint8Array.from(state),
        ),
      );
      const sealed = new Uint8Array(iv.length + ciphertext.length);
      sealed.set(iv);
      sealed.set(ciphertext, iv.length);
      return sealed;
    },
  };
};

const messagingStore = (): SecureMessagingStore => {
  const journal = new Map<string, string>();
  const conversations = new Map<string, SecureMessagingStoredConversation>();
  const receipts = new Map<string, string>();
  const outbox = new Map<string, SecureMessagingOutboxEntry>();
  return {
    getDispatch: async (k) => journal.get(k) ?? null,
    changeDispatch: async (k, prior, next) => {
      if ((journal.get(k) ?? null) !== prior) return false;
      journal.set(k, next);
      return true;
    },
    commit: async ({
      conversation,
      expectedRevision,
      inbound,
      outbox: next,
    }) => {
      const prior = conversations.get(conversation.conversationId);
      if (
        (expectedRevision === undefined && prior !== undefined) ||
        (expectedRevision !== undefined && prior?.revision !== expectedRevision)
      )
        return "state-conflict";
      if (inbound !== undefined) {
        const key = `${inbound.conversationId}:${inbound.messageId}`;
        const digest = receipts.get(key);
        if (digest !== undefined && digest !== inbound.digest)
          return "replay-conflict";
        receipts.set(key, inbound.digest);
      }
      conversations.set(conversation.conversationId, {
        ...conversation,
        sealedState: conversation.sealedState.slice(),
      });
      for (const entry of next ?? []) outbox.set(entry.queueId, entry);
      return "committed";
    },
    inspectInbound: async ({ conversationId, digest, messageId }) => {
      const prior = receipts.get(`${conversationId}:${messageId}`);
      return prior === undefined
        ? "new"
        : prior === digest
          ? "duplicate"
          : "conflict";
    },
    listOutbox: async (limit) => [...outbox.values()].slice(0, limit),
    loadConversation: async (conversationId) =>
      conversations.get(conversationId),
    recordInbound: async (receipt) => {
      const key = `${receipt.conversationId}:${receipt.messageId}`;
      const prior = receipts.get(key);
      if (prior === receipt.digest) return "duplicate";
      if (prior !== undefined) return "conflict";
      receipts.set(key, receipt.digest);
      return "recorded";
    },
    removeConversation: async (conversationId, expectedRevision) => {
      if (conversations.get(conversationId)?.revision !== expectedRevision)
        return false;
      conversations.delete(conversationId);
      return true;
    },
    removeOutbox: async (queueIds) => {
      for (const queueId of queueIds) outbox.delete(queueId);
    },
  };
};

test("bridges an opaque protected frame and authenticates before app routing", async () => {
  const memory = network();
  const aliceEvents: string[] = [];
  const bobEvents: string[] = [];
  const alice = createFederatedDeliveryService({
    directory: directory("alice.example", "bob-laptop", aliceEvents),
    limits,
    localDomain: "alice.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "alice.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("alice.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("alice.example"),
  });
  const bob = createFederatedDeliveryService({
    directory: directory("bob.example", "alice-phone", bobEvents),
    limits,
    localDomain: "bob.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "bob.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("bob.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("bob.example"),
  });
  const protectedFrame = crypto.getRandomValues(new Uint8Array(128));
  await alice.send([
    {
      bytes: protectedFrame,
      conversationId: "c_7gsC1fWaQWqvPYxV",
      id: "message-1",
      kind: "application",
      recipientDeviceId: "bob-laptop",
    },
  ]);

  const outer = memory.queues.get("bob.example")?.[0]?.envelope;
  expect(outer?.routeId).toBe("bob-laptop");
  expect(outer?.routeId).not.toBe("c_7gsC1fWaQWqvPYxV");
  expect(bobEvents).toEqual([]);
  const received = await bob.receive({ deviceId: "bob-laptop" });
  expect(bobEvents).toEqual(["session", "route", "session"]);
  expect(received.messages[0]?.conversationId).toBe("c_7gsC1fWaQWqvPYxV");
  expect(received.messages[0]?.bytes).toEqual(protectedFrame);
  if (received.cursor === undefined) throw new Error("Missing cursor.");
  await bob.acknowledge({ deviceId: "bob-laptop", cursor: received.cursor });
  expect((await bob.receive({ deviceId: "bob-laptop" })).messages).toEqual([]);
});

test("never resolves application routing for an invalid signature", async () => {
  const memory = network();
  const events: string[] = [];
  const alice = createFederatedDeliveryService({
    directory: directory("alice.example", "bob-laptop", []),
    limits,
    localDomain: "alice.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "alice.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("alice.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("alice.example"),
  });
  await alice.send([
    {
      bytes: Uint8Array.of(1),
      conversationId: "c_7gsC1fWaQWqvPYxV",
      id: "message-2",
      kind: "application",
      recipientDeviceId: "bob-laptop",
    },
  ]);
  const queued = memory.queues.get("bob.example");
  if (queued === undefined || queued[0] === undefined)
    throw new Error("Missing fixture.");
  const signature = queued[0].signature.signature;
  signature[0] = (signature[0] ?? 0) ^ 1;
  const bob = createFederatedDeliveryService({
    directory: directory("bob.example", "alice-phone", events),
    limits,
    localDomain: "bob.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "bob.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("bob.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("bob.example"),
  });
  await expect(bob.receive({ deviceId: "bob-laptop" })).rejects.toThrow(
    "signature",
  );
  expect(events).toEqual(["session"]);
});

test("carries a real strict-E2EE MLS welcome and bidirectional messages across domains", async () => {
  const authentication = authenticationService();
  const protection = await stateProtection();
  const providerOptions = {
    authenticationService: authentication,
    authorizeMembershipChange: () => true,
    stateProtection: protection,
  };
  const aliceProvider = await createMlsMessagingProvider(providerOptions);
  const bobProvider = await createMlsMessagingProvider(providerOptions);
  const aliceCredential = await aliceProvider.createDeviceCredential({
    deviceId: "alice-phone",
    identityId: "alice",
  });
  const bobCredential = await bobProvider.createDeviceCredential({
    deviceId: "bob-laptop",
    identityId: "bob",
  });
  const directoryStore = createSyntheticEnrollmentStore();
  const enroll = async (credential: typeof aliceCredential) => {
    const directory = createMessagingDirectory({
      recovery: { independent: true, verifyContinuity: async () => true },
      tenantId: "test",
      actor: {
        identityId: credential.identityId,
        deviceId: credential.deviceId,
        revision: 1,
      },
      store: directoryStore,
      synthetic: true,
      authority: {
        authorize: async () => true,
        verifyEnrollment: async () => true,
        verifyPackage: async () => true,
        approve: async () => crypto.randomUUID(),
      },
    });
    await directory.enroll(credential, 1, "fixture");
    return directory;
  };
  const aliceDirectory = await enroll(aliceCredential),
    bobDirectory = await enroll(bobCredential);
  const memory = network();
  const aliceDelivery = createFederatedDeliveryService({
    directory: directory("alice.example", "bob-laptop", []),
    limits,
    localDomain: "alice.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "alice.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("alice.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("alice.example"),
  });
  const bobDelivery = createFederatedDeliveryService({
    directory: directory("bob.example", "alice-phone", []),
    limits,
    localDomain: "bob.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "bob.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("bob.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("bob.example"),
  });
  let id = 0;
  const common = {
    idFactory: () => `membership-${id++}`,
    enrollmentRevision: 1,
    syntheticDirectory: true as const,
    membershipPolicy: {
      authorize: () => true,
      reviewInvitation: () => "accept" as const,
    },
    policy: {
      authorize: () => true,
      maximumFrameBytes: 1_000_000,
      maximumFutureSkewMs: 300_000,
      maximumMessageBytes: 1_024,
      maximumTtlMs: 60_000,
      securityMode: "strict-e2ee" as const,
    },
  };
  const alice = createSecureMessagingClient({
    ...common,
    delivery: aliceDelivery,
    deviceCredential: aliceCredential,
    keyPackageDirectory: aliceDirectory,
    provider: aliceProvider,
    lifecycle: {
      authorize: async () => true,
      verifyRejoin: async () => false,
      review: async () => undefined,
    },
    deliveryGuard: {
      tenantId: "test",
      authorize: async () => true,
      review: async () => undefined,
    },
    store: messagingStore(),
  });
  const bob = createSecureMessagingClient({
    ...common,
    delivery: bobDelivery,
    deviceCredential: bobCredential,
    keyPackageDirectory: bobDirectory,
    provider: bobProvider,
    lifecycle: {
      authorize: async () => true,
      verifyRejoin: async () => false,
      review: async () => undefined,
    },
    deliveryGuard: {
      tenantId: "test",
      authorize: async () => true,
      review: async () => undefined,
    },
    store: messagingStore(),
  });

  await bob.publishKeyPackage(Date.now() + 30_000);
  await alice.createConversation("c_7gsC1fWaQWqvPYxV");
  expect(
    (
      await alice.invite({
        deviceId: "bob-laptop",
        enrollmentRevision: 1,
        conversationId: "c_7gsC1fWaQWqvPYxV",
        identityId: "bob",
        ttlMs: 30_000,
      })
    ).delivery,
  ).toBe("delivered");
  expect((await capture(bob)).joined).toEqual(["c_7gsC1fWaQWqvPYxV"]);

  await alice.send({
    conversationId: "c_7gsC1fWaQWqvPYxV",
    id: "alice-message",
    plaintext: new TextEncoder().encode("hello Bob"),
    purpose: "chat.message",
    recipientDeviceId: "bob-laptop",
    ttlMs: 30_000,
  });
  const receivedByBob = await capture(bob);
  expect(receivedByBob.messages[0]?.kind).toBe("application");
  if (receivedByBob.messages[0]?.kind === "application")
    expect(
      new TextDecoder().decode(receivedByBob.messages[0].message.plaintext),
    ).toBe("hello Bob");

  await bob.send({
    conversationId: "c_7gsC1fWaQWqvPYxV",
    id: "bob-message",
    plaintext: new TextEncoder().encode("hello Alice"),
    purpose: "chat.message",
    recipientDeviceId: "alice-phone",
    ttlMs: 30_000,
  });
  const receivedByAlice = await capture(alice);
  expect(receivedByAlice.messages[0]?.kind).toBe("application");
  if (receivedByAlice.messages[0]?.kind === "application")
    expect(
      new TextDecoder().decode(receivedByAlice.messages[0].message.plaintext),
    ).toBe("hello Alice");

  const allOuter = [...memory.queues.values()].flat();
  expect(allOuter.length).toBe(0);
});
import type { AuthenticationService } from "@absolutejs/e2ee";
import {
  createMlsMessagingProvider,
  type MlsStateProtection,
} from "@absolutejs/e2ee-mls";
import {
  createSecureMessagingClient,
  type SecureMessagingOutboxEntry,
  type SecureMessagingStore,
  type SecureMessagingStoredConversation,
} from "@absolutejs/secure-messaging";

test("records the transport for federation health", async () => {
  clearFederationHealthLog();
  const memory = network();
  const failing = memory.transport("alice.example");
  const alice = createFederatedDeliveryService({
    directory: directory("alice.example", "bob-laptop", []),
    limits,
    localDomain: "alice.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "alice.example"),
    signatureProvider: signatures,
    journal: fixtureJournal("alice.example"),
    transport: {
      ...failing,
      durableDeduplication: true,
      send: async () => {
        throw Object.assign(new Error("Service Unavailable"), {
          status: 503,
        });
      },
    },
  });
  for (const id of ["message-1", "message-2", "message-3"])
    await expect(
      alice.send([
        {
          bytes: Uint8Array.of(1),
          conversationId: "c_7gsC1fWaQWqvPYxV",
          id,
          kind: "application",
          recipientDeviceId: "bob-laptop",
        },
      ]),
    ).rejects.toThrow();
  const check = createFederationHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "federation_transport",
  );
  const result = await check?.check();
  expect(result?.status).toBe("fail");
  expect(result?.observed?.failing).toEqual(["send"]);
  clearFederationHealthLog();
});

test("records the route directory for federation health", async () => {
  clearFederationHealthLog();
  const memory = network();
  const alice = createFederatedDeliveryService({
    directory: {
      ...directory("alice.example", "bob-laptop", []),
      resolveOutboundRoute: async () => {
        throw Object.assign(new Error("Connection terminated"), {
          code: "57P01",
        });
      },
    },
    limits,
    localDomain: "alice.example",
    maximumMessagesPerReceive: 10,
    now: () => now,
    inbox: fixtureInbox(memory, "alice.example"),
    signatureProvider: signatures,
    transport: {
      ...memory.transport("alice.example"),
      durableDeduplication: true,
    },
    journal: fixtureJournal("alice.example"),
  });
  for (const id of ["message-1", "message-2", "message-3"])
    await expect(
      alice.send([
        {
          bytes: Uint8Array.of(1),
          conversationId: "c_7gsC1fWaQWqvPYxV",
          id,
          kind: "application",
          recipientDeviceId: "bob-laptop",
        },
      ]),
    ).rejects.toThrow();
  const check = createFederationHealthChecks({ graceMs: 0 }).find(
    (entry) => entry.name === "federation_directory",
  );
  const result = await check?.check();
  expect(result?.status).toBe("fail");
  expect(result?.observed?.failing).toEqual(["resolveOutboundRoute"]);
  clearFederationHealthLog();
});

test("lost acknowledgement reuses exact signed envelope across restart", async () => {
  const memory = network(),
    journal = fixtureJournal(),
    seen: SignedFederationEnvelope[] = [];
  let clock = now;
  const service = () =>
    createFederatedDeliveryService({
      directory: directory("alice.example", "bob-laptop", []),
      limits,
      localDomain: "alice.example",
      maximumMessagesPerReceive: 10,
      now: () => clock,
      inbox: fixtureInbox(memory, "alice.example"),
      signatureProvider: signatures,
      journal,
      transport: {
        ...network().transport("alice.example"),
        durableDeduplication: true,
        async send(batch) {
          seen.push(...batch);
          if (seen.length === 1) throw Error("lost");
        },
      },
    });
  const msg = {
    bytes: new Uint8Array(128),
    conversationId: "c_7gsC1fWaQWqvPYxV",
    id: "message-1",
    kind: "application" as const,
    recipientDeviceId: "bob-laptop",
  };
  await expect(service().send([msg])).rejects.toThrow();
  clock += 50;
  await service().send([msg]);
  expect(seen[1]).toEqual(seen[0]);
  msg.bytes[0] = 1;
  await expect(service().send([msg])).rejects.toThrow();
  expect(seen.length).toBe(2);
});

test("revocation during verified routing quarantines before delivery and foreign devices cannot acknowledge", async () => {
  const memory = network();
  let revoked = false,
    holds = 0;
  const domain = "bob.example";
  const route = directory(domain, "alice-phone", []);
  const inbox = fixtureInbox(memory, domain);
  const make = (name: string) =>
    createFederatedDeliveryService({
      localDomain: name,
      limits,
      now: () => now,
      maximumMessagesPerReceive: 10,
      signatureProvider: signatures,
      transport: { ...memory.transport(name), durableDeduplication: true },
      journal: fixtureJournal(name),
      inbox:
        name === domain
          ? {
              ...inbox,
              quarantine: async () => {
                holds++;
              },
            }
          : fixtureInbox(memory, name),
      directory:
        name === domain
          ? {
              ...route,
              resolveInboundSession: async (i) =>
                revoked ? undefined : route.resolveInboundSession(i),
              resolveVerifiedInboundRoute: async (e) => {
                revoked = true;
                return route.resolveVerifiedInboundRoute(e);
              },
            }
          : directory(name, "bob-laptop", []),
    });
  const receiver = make(domain);
  await make("alice.example").send([
    {
      id: "test",
      kind: "application",
      bytes: Uint8Array.of(42),
      conversationId: "c_7gsC1fWaQWqvPYxV",
      recipientDeviceId: "bob-laptop",
    },
  ]);
  await expect(
    receiver.acknowledge({ deviceId: "bob-laptop", cursor: "unknown" }),
  ).rejects.toThrow();
  await expect(receiver.receive({ deviceId: "alice-phone" })).rejects.toThrow();
  await expect(receiver.receive({ deviceId: "bob-laptop" })).rejects.toThrow();
  expect(holds).toBe(1);
  await expect(
    receiver.acknowledge({
      deviceId: "alice-phone",
      cursor: "cursor:bob.example",
    }),
  ).rejects.toThrow();
});
