import { Buffer } from "node:buffer";
import { isIP } from "node:net";
import { request as httpsRequest } from "node:https";
import { checkServerIdentity } from "node:tls";
import { decodeFederationHttpsAdvertisement } from "./codec";
import {
  HTTPS_FEDERATION_PROTOCOL,
  HTTPS_FEDERATION_WELL_KNOWN_PATH,
  type FederationHttpsPeer,
  type FederationHttpsPeerDirectory,
  type FederationMutualTlsClient,
} from "./types";

const normalizeFingerprint = (value: string): string => value.toUpperCase();
const pem = (value: string | Uint8Array): string | Buffer =>
  typeof value === "string" ? value : Buffer.from(value);
const CONNECTION_ATTEMPT_DELAY_MS = 250;
const MAXIMUM_PEER_ADDRESSES = 16;

const isPrivateIpv4 = (address: string): boolean => {
  const octets = address.split(".").map(Number);
  const first = octets[0] ?? -1;
  const second = octets[1] ?? -1;
  return (
    first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 100 && second >= 64 && second <= 127) ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && (second === 0 || second === 168)) ||
    (first === 198 && (second === 18 || second === 19)) ||
    (first === 198 && second === 51 && octets[2] === 100) ||
    (first === 203 && second === 0 && octets[2] === 113) ||
    first >= 224
  );
};

export const isPublicFederationAddress = (address: string): boolean => {
  const family = isIP(address);
  if (family === 4) return !isPrivateIpv4(address);
  if (family !== 6) return false;
  const normalized = address.toLowerCase();
  if (normalized.startsWith("::ffff:"))
    return isPublicFederationAddress(normalized.slice(7));
  return !(
    normalized === "::" ||
    normalized === "::1" ||
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe8") ||
    normalized.startsWith("fe9") ||
    normalized.startsWith("fea") ||
    normalized.startsWith("feb") ||
    normalized.startsWith("2001:db8:") ||
    normalized.startsWith("ff")
  );
};

export type NodeMutualTlsFederationClientOptions = {
  readonly addressPolicy?: "allow-private" | "public-only";
  readonly ca: string | Uint8Array;
  readonly certificate: string | Uint8Array;
  readonly key: string | Uint8Array;
  readonly maximumResponseBytes: number;
  readonly requestTimeoutMs: number;
};

const requestAddress = (
  options: NodeMutualTlsFederationClientOptions,
  input: Parameters<FederationMutualTlsClient["request"]>[0],
  address: string,
  signal: AbortSignal,
) =>
  new Promise<Awaited<ReturnType<FederationMutualTlsClient["request"]>>>(
    (resolve, reject) => {
      let authenticatedCertificateFingerprintSha256: string | undefined;
      const request = httpsRequest(
        {
          ca: pem(options.ca),
          cert: pem(options.certificate),
          checkServerIdentity: (hostname, certificate) => {
            const identityError = checkServerIdentity(hostname, certificate);
            if (identityError !== undefined) return identityError;
            const pins =
              input.peer.certificateFingerprintsSha256.map(
                normalizeFingerprint,
              );
            if (
              pins.length > 0 &&
              !pins.includes(normalizeFingerprint(certificate.fingerprint256))
            )
              return Object.assign(
                new Error("Federation HTTPS certificate pin mismatch."),
                { federationFailure: "authentication" },
              );
            authenticatedCertificateFingerprintSha256 = normalizeFingerprint(
              certificate.fingerprint256,
            );
            return undefined;
          },
          headers: {
            ...input.headers,
            "content-length": String(input.body?.length ?? 0),
            host:
              input.peer.port === 443
                ? input.peer.domain
                : `${input.peer.domain}:${input.peer.port}`,
          },
          hostname: address,
          key: pem(options.key),
          method: input.method,
          path: input.path,
          port: String(input.peer.port),
          rejectUnauthorized: true,
          servername: input.peer.domain,
          signal,
        },
        (response) => {
          const chunks: Uint8Array[] = [];
          let total = 0;
          response.on("data", (chunk: Uint8Array) => {
            total += chunk.length;
            if (total > options.maximumResponseBytes) {
              request.destroy(
                new Error("Federation HTTPS response exceeds policy."),
              );
              return;
            }
            chunks.push(Uint8Array.from(chunk));
          });
          response.on("end", () => {
            if (authenticatedCertificateFingerprintSha256 === undefined) {
              reject(
                Object.assign(
                  new Error("Federation HTTPS peer certificate is absent."),
                  { federationFailure: "authentication" },
                ),
              );
              return;
            }
            const headers: Record<string, string> = {};
            for (const [name, value] of Object.entries(response.headers))
              if (typeof value === "string") headers[name] = value;
              else if (Array.isArray(value)) headers[name] = value.join(", ");
            resolve({
              body: Uint8Array.from(chunks.flatMap((chunk) => [...chunk])),
              certificateFingerprintSha256:
                authenticatedCertificateFingerprintSha256,
              headers: Object.freeze(headers),
              status: response.statusCode ?? 0,
            });
          });
        },
      );
      const timedOut = () => {
        const error = new Error("Federation HTTPS request timed out.");
        error.name = "TimeoutError";
        request.destroy(error);
      };
      // The socket timeout only notices silence: a peer that drips a byte at
      // a time would hold the request until the size limit. This one bounds
      // the whole request.
      const deadline = setTimeout(timedOut, options.requestTimeoutMs);
      deadline.unref?.();
      request.on("close", () => clearTimeout(deadline));
      request.setTimeout(options.requestTimeoutMs, timedOut);
      request.on("error", reject);
      if (input.body !== undefined) request.write(input.body);
      request.end();
    },
  );

const delayedRequestAddress = async (
  options: NodeMutualTlsFederationClientOptions,
  input: Parameters<FederationMutualTlsClient["request"]>[0],
  address: string,
  delayMs: number,
  signal: AbortSignal,
) => {
  if (delayMs > 0)
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(resolve, delayMs);
      signal.addEventListener(
        "abort",
        () => {
          clearTimeout(timer);
          reject(signal.reason);
        },
        { once: true },
      );
    });
  return requestAddress(options, input, address, signal);
};

export const createNodeMutualTlsFederationClient = (
  options: NodeMutualTlsFederationClientOptions,
): FederationMutualTlsClient => ({
  request: async (input) => {
    const addresses = [...new Set(input.peer.addresses)];
    if (
      addresses.length === 0 ||
      addresses.length > MAXIMUM_PEER_ADDRESSES ||
      !Number.isSafeInteger(input.peer.port) ||
      input.peer.port < 1 ||
      input.peer.port > 65_535 ||
      !input.path.startsWith("/") ||
      input.path.includes("#")
    ) {
      throw new Error("Federation HTTPS peer or request path is invalid.");
    }
    if (
      addresses.some(
        (address) =>
          isIP(address) === 0 ||
          ((options.addressPolicy ?? "public-only") === "public-only" &&
            !isPublicFederationAddress(address)),
      )
    ) {
      throw Object.assign(
        new Error("Federation HTTPS address policy rejected the peer."),
        { federationFailure: "policy" },
      );
    }
    // Racing writes can dispatch a second POST while the first receipt is pending.
    if (input.method === "POST") addresses.splice(1);
    const controllers = addresses.map(() => new AbortController());
    try {
      return await Promise.any(
        addresses.map((address, index) =>
          (() => {
            const controller = controllers[index];
            if (controller === undefined)
              throw new Error("Federation HTTPS race state is invalid.");
            return delayedRequestAddress(
              options,
              input,
              address,
              index * CONNECTION_ATTEMPT_DELAY_MS,
              controller.signal,
            );
          })(),
        ),
      );
    } catch (error) {
      // An address that reached the peer and was refused (a pin mismatch, a
      // missing certificate) says more than the ones that never connected,
      // whatever order the race listed them in.
      const reached =
        error instanceof AggregateError
          ? error.errors
              .map((each: unknown) =>
                each instanceof Object
                  ? Reflect.get(each, "federationFailure")
                  : undefined,
              )
              .find((kind): kind is string => typeof kind === "string")
          : undefined;
      throw Object.assign(
        new Error("Every federation HTTPS address failed.", { cause: error }),
        reached === undefined ? {} : { federationFailure: reached },
      );
    } finally {
      for (const controller of controllers)
        controller.abort(new Error("Federation HTTPS race settled."));
    }
  },
});

export const discoverFederationHttpsPeer = async (input: {
  readonly addresses: readonly string[];
  readonly client: FederationMutualTlsClient;
  readonly domain: string;
  readonly maximumAdvertisementBytes: number;
  readonly maximumAdvertisementTtlMs: number;
  readonly maximumClockSkewMs: number;
  readonly now: number;
  readonly port?: number;
}): Promise<FederationHttpsPeer> => {
  const port = input.port ?? 443;
  const bootstrap: FederationHttpsPeer = {
    addresses: input.addresses,
    certificateFingerprintsSha256: [],
    contract: 1,
    createdAt: input.now,
    domain: input.domain,
    expiresAt: input.now + input.maximumAdvertisementTtlMs,
    maximumBatchBytes: 1,
    maximumBatchMessages: 1,
    messagesPath:
      "/.well-known/absolutejs-secure-messaging-federation/v2/messages",
    port,
    protocol: HTTPS_FEDERATION_PROTOCOL,
    requiresMutualTls: true,
  };
  const response = await input.client.request({
    headers: { accept: "application/absolutejs-federation-advertisement+json" },
    method: "GET",
    path: HTTPS_FEDERATION_WELL_KNOWN_PATH,
    peer: bootstrap,
  });
  // The peer's status goes with the error, so a refusal (401, 403), a peer
  // that is down (5xx) and one limiting requests (429) each say so.
  if (response.status !== 200)
    throw Object.assign(
      new Error("Federation HTTPS discovery response is invalid."),
      { status: response.status },
    );
  if (
    response.headers["content-type"]?.split(";", 1)[0]?.trim() !==
    "application/absolutejs-federation-advertisement+json"
  )
    throw Object.assign(
      new Error("Federation HTTPS discovery response is invalid."),
      { federationFailure: "invalid" },
    );
  const advertisement = decodeFederationHttpsAdvertisement(response.body, {
    expectedDomain: input.domain,
    maximumBytes: input.maximumAdvertisementBytes,
    maximumClockSkewMs: input.maximumClockSkewMs,
    maximumTtlMs: input.maximumAdvertisementTtlMs,
    now: input.now,
  });
  if (
    !advertisement.certificateFingerprintsSha256.includes(
      response.certificateFingerprintSha256,
    )
  )
    throw Object.assign(
      new Error("Discovery did not pin the authenticated TLS certificate."),
      { federationFailure: "authentication" },
    );
  return Object.freeze({
    ...advertisement,
    addresses: Object.freeze([...input.addresses]),
    port,
  });
};

export const createFederationHttpsPeerDirectory = (input: {
  readonly client: FederationMutualTlsClient;
  readonly maximumAdvertisementBytes: number;
  readonly maximumAdvertisementTtlMs: number;
  readonly maximumClockSkewMs: number;
  readonly now?: () => number;
  readonly resolveAddresses: (domain: string) => Promise<readonly string[]>;
  readonly resolvePort?: (domain: string) => number;
}): FederationHttpsPeerDirectory => {
  const cache = new Map<string, FederationHttpsPeer>();
  return {
    resolve: async (domain) => {
      const now = input.now?.() ?? Date.now();
      const cached = cache.get(domain);
      if (cached !== undefined && cached.expiresAt > now) return cached;
      const peer = await discoverFederationHttpsPeer({
        addresses: await input.resolveAddresses(domain),
        client: input.client,
        domain,
        maximumAdvertisementBytes: input.maximumAdvertisementBytes,
        maximumAdvertisementTtlMs: input.maximumAdvertisementTtlMs,
        maximumClockSkewMs: input.maximumClockSkewMs,
        now,
        port: input.resolvePort?.(domain),
      });
      cache.set(domain, peer);
      return peer;
    },
  };
};
