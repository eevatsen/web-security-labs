import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const API_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
export const SECURITY_LOG_PATH = resolve(API_ROOT, process.env.SECURITY_LOG || "./logs/security.jsonl");

let writeErrReported = false;

try {
  mkdirSync(dirname(SECURITY_LOG_PATH), { recursive: true });
} catch {
  // обробляється під час запису
}

// Безпечне обрізання аргументу від клієнта до 64 символів (JSON.stringify екранує \n та керувальні коди)
export function safeArg(val) {
  return String(val ?? "").slice(0, 64);
}

/**
 * Записує структуровану подію безпеки за словником OWASP Logging Vocabulary
 * одним рядком JSON у SECURITY_LOG (JSON Lines).
 * Секрети, паролі, токени, cookie, ключі станцій та query-рядки до журналу не потрапляють.
 */
export function logSecurityEvent(req, { event, level = "INFO", description = "", status = 0 }) {
  const rawUri = req ? String(req.originalUrl || req.url || "/") : "";
  const cleanUri = rawUri.split("?")[0]; // завжди без рядка запиту

  const entry = {
    datetime: new Date().toISOString(),
    appid: "ecomonitoring.api",
    event: String(event),
    level: String(level),
    description: String(description),
    source_ip: req ? String(req.ip || req.socket?.remoteAddress || "unknown") : "local",
    useragent: req ? String(req.get?.("user-agent") || "").slice(0, 200) : "",
    request_method: req ? String(req.method || "") : "SYSTEM",
    request_uri: cleanUri,
    status: Number(status) || 0,
    request_id: req?.id || "system",
  };

  try {
    mkdirSync(dirname(SECURITY_LOG_PATH), { recursive: true });
    appendFileSync(SECURITY_LOG_PATH, JSON.stringify(entry) + "\n", "utf8");
  } catch (e) {
    if (!writeErrReported) {
      writeErrReported = true;
      console.error("[audit] Помилка запису в журнал безпеки:", e?.message || e);
    }
  }
  return entry;
}
