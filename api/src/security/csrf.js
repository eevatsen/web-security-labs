import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { verifyAccessToken } from "../auth/tokens.js";
import { logSecurityEvent } from "./audit.js";

function loadCsrfSecret() {
  const s = process.env.CSRF_SECRET;
  if (!s || s.length < 32) {
    console.error("[csrf] FATAL: CSRF_SECRET не задано або коротше за 32 символи");
    process.exit(1);
  }
  return s;
}

const CSRF_SECRET = loadCsrfSecret();
const CSRF_TTL_SEC = 2 * 60 * 60; // 2 години

function sign(payload) {
  return createHmac("sha256", CSRF_SECRET).update(payload).digest("base64url");
}

// Формат токена: <expUnix>.<nonce>.<hmac> (прив'язано до sub через HMAC)
export function issueCsrfToken(sub) {
  const exp = Math.floor(Date.now() / 1000) + CSRF_TTL_SEC;
  const nonce = randomBytes(16).toString("base64url");
  const sig = sign(`${sub}.${exp}.${nonce}`);
  return `${exp}.${nonce}.${sig}`;
}

export function verifyCsrfToken(token, sub) {
  if (typeof token !== "string" || typeof sub !== "string" || !sub) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  if (!nonce || !sig) return false;

  const expected = sign(`${sub}.${expStr}.${nonce}`);
  const b1 = Buffer.from(sig, "utf8");
  const b2 = Buffer.from(expected, "utf8");
  if (b1.length !== b2.length) return false;
  return timingSafeEqual(b1, b2);
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const CSRF_EXEMPT_PATHS = new Set(["/auth/login", "/auth/refresh", "/auth/mfa/verify"]);

// Глобальний захист від CSRF: Fetch Metadata + перевірка HMAC-токена для запитів із cookie accessToken
export function csrfProtection(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();

  const fetchSite = (req.get("sec-fetch-site") || "").toLowerCase();
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    logSecurityEvent(req, {
      event: "csrf_rejected:fetch_metadata",
      level: "WARN",
      description: "Запит відхилено перевіркою Sec-Fetch-Site",
      status: 403,
    });
    return res.status(403).json({ error: "csrf_rejected" });
  }

  // Якщо клієнт надсилає cookie accessToken і маршрут не в списку винятків — вимагаємо X-CSRF-Token
  const accessCookie = req.cookies?.accessToken;
  if (accessCookie && !CSRF_EXEMPT_PATHS.has(req.path)) {
    const payload = verifyAccessToken(accessCookie);
    if (!payload || !payload.sub) {
      logSecurityEvent(req, {
        event: "csrf_rejected:invalid_cookie",
        level: "WARN",
        description: "Запит із недійсною cookie відхилено перевіркою CSRF",
        status: 403,
      });
      return res.status(403).json({ error: "csrf_rejected" });
    }
    const csrfHeader = req.get("x-csrf-token") || "";
    if (!verifyCsrfToken(csrfHeader, String(payload.sub))) {
      logSecurityEvent(req, {
        event: "csrf_rejected:missing_or_invalid_token",
        level: "WARN",
        description: "Відсутній або недійсний заголовок X-CSRF-Token",
        status: 403,
      });
      return res.status(403).json({ error: "csrf_rejected" });
    }
  }

  return next();
}
