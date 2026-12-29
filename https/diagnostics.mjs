// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
  {
    name: "createFederationHttpsPeerDirectory",
    from: "@absolutejs/secure-messaging-federation-https",
    fields: {
      maximumAdvertisementBytes: "number",
      maximumAdvertisementTtlMs: "number",
      maximumClockSkewMs: "number",
      now: "function",
      resolveAddresses: "function",
      resolvePort: "function",
    },
  },
  {
    name: "createHttpsFederationTransportAdapter",
    from: "@absolutejs/secure-messaging-federation-https",
    fields: { now: "function", localDomain: "string" },
  },
];
function inspectSecureMessagingFederationHttps(review, { absent, unknown }) {
  const { call, errors, pending } = review;
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
    const field = call.argumentField?.(0, key);
    if (!field || field.literal === absent) {
      continue;
    }
    const { literal: value, callback } = field;
    if (value === unknown && callback === unknown) {
      pending.add(key);
      continue;
    }
    const valid = Array.isArray(kind)
      ? kind.includes(value)
      : kind === "function"
        ? callback === true
        : typeof value === kind;
    if (!valid) {
      errors.add(
        "Set " +
          key +
          " to " +
          (Array.isArray(kind) ? "one of " + kind.join(", ") : "a " + kind),
      );
      continue;
    }
    if (
      ["maximumAdvertisementBytes", "maximumAdvertisementTtlMs"].includes(
        key,
      ) &&
      !(Number.isSafeInteger(value) && value > 0)
    )
      errors.add("Use a positive integer for " + key);
    if (
      ["maximumClockSkewMs"].includes(key) &&
      !(Number.isSafeInteger(value) && value >= 0)
    )
      errors.add("Use a nonnegative integer for " + key);
  }
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "secure-messaging-federation-https diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectSecureMessagingFederationHttps);
  },
};
