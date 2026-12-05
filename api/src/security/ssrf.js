import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { config } from "../config.js";

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;       // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true;                 // link-local
  if (a === 172 && b >= 16 && b <= 31) return true;        // RFC 1918
  if (a === 192 && b === 168) return true;                 // RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true;    // benchmarking
  if (a >= 224) return true;                               // multicast / reserved
  return false;
}

function isPrivateOrReservedIp(rawIp) {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, "");
  const v = isIP(ip);
  if (v === 4) return isPrivateOrReservedIpv4(ip);
  if (v === 6) {
    if (ip === "::" || ip === "::1") return true;
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // unique local fc00::/7
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true; // link-local fe80::/10
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
    if (mapped) return isPrivateOrReservedIpv4(mapped[1]);
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(ip);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIpv4(v4);
    }
    return false;
  }
  return true;
}

/**
 * Перевіряє URL зовнішнього джерела імпорту перед виконанням запиту.
 * Порядок: розбір URL -> відсутність облікових даних -> схема http/https ->
 * allowlist host:port -> перевірка IP та DNS-розв'язання на приватні/службові діапазони.
 */
export async function validateImportUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, reason: "invalid_url" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, reason: "invalid_url" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "bad_scheme" };
  }

  const defaultPort = parsed.protocol === "https:" ? "443" : "80";
  const effectivePort = parsed.port || defaultPort;
  const hostKey = `${parsed.hostname.toLowerCase()}:${effectivePort}`;

  // 1. Явний allowlist перевіряється першим (дозволяє локальний стенд 127.0.0.1:4100)
  if (config.importAllowedHosts.includes(hostKey)) {
    return { ok: true, url: parsed };
  }

  // 2. Для решти адрес — заборона локальних, приватних і службових діапазонів
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    return { ok: false, reason: "blocked_host" };
  }
  if (isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return { ok: false, reason: "blocked_host" };
    }
    return { ok: true, url: parsed };
  }

  try {
    const records = await lookup(hostname, { all: true });
    if (!records || records.length === 0) {
      return { ok: false, reason: "blocked_host" };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { ok: false, reason: "blocked_host" };
      }
    }
  } catch {
    return { ok: false, reason: "blocked_host" };
  }

  return { ok: true, url: parsed };
}
