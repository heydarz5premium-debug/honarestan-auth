import { isIP } from "node:net";

function isValidProxyEntry(value) {
  const parts = value.split("/");
  if (parts.length > 2) return false;

  const address = parts[0];
  const family = isIP(address);
  if (!family) return false;
  if (parts.length === 1) return true;

  const prefixText = parts[1];
  if (!/^\d+$/.test(prefixText)) return false;
  const prefix = Number(prefixText);
  const maxPrefix = family === 4 ? 32 : 128;
  // A /0 subnet trusts every possible peer and is equivalent to trust-all.
  return Number.isInteger(prefix) && prefix >= 1 && prefix <= maxPrefix;
}

/**
 * Parse a strict comma-separated list of trusted proxy IPs/CIDRs.
 * Empty configuration means Express must trust no proxy headers.
 */
export function parseTrustedProxyCidrs(raw) {
  if (raw === undefined || raw === null) return [];
  if (typeof raw !== "string") {
    throw new Error("TRUST_PROXY_CIDRS must be a comma-separated list of IP addresses or CIDRs.");
  }
  if (raw.trim() === "") return [];

  const entries = raw.split(",").map((entry) => entry.trim());
  if (entries.some((entry) => entry.length === 0)) {
    throw new Error("TRUST_PROXY_CIDRS must not contain empty entries.");
  }

  const unique = [...new Set(entries)];
  for (const entry of unique) {
    if (!isValidProxyEntry(entry)) {
      throw new Error(
        `Invalid TRUST_PROXY_CIDRS entry: ${entry}. Use explicit IPv4/IPv6 addresses or CIDRs only.`
      );
    }
  }
  return unique;
}
