import rateLimit from "express-rate-limit";
import { logSecurityEvent, safeArg } from "./audit.js";

export const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: Number(process.env.LOGIN_RATE_LIMIT) || 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => {
    const ip = req.ip || req.socket?.remoteAddress || "unknown";
    const user = typeof req.body?.username === "string" ? req.body.username.trim().toLowerCase() : "";
    return `${ip}:${user}`;
  },
  handler: (req, res) => {
    const user = typeof req.body?.username === "string" ? req.body.username.trim() : "unknown";
    logSecurityEvent(req, {
      event: `excess_rate_limit_exceeded:${safeArg(user)}`,
      level: "WARN",
      description: "Перевищено обмеження частоти спроб входу",
      status: 429,
    });
    res.status(429).json({ error: "too_many_requests" });
  },
});

export const telemetryLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (req) => `station:${req.params.id || "unknown"}`,
  handler: (req, res) => {
    logSecurityEvent(req, {
      event: `excess_rate_limit_exceeded:station/${safeArg(req.params.id)}`,
      level: "WARN",
      description: "Перевищено обмеження частоти телеметрії станції",
      status: 429,
    });
    res.status(429).json({ error: "rate_limit_exceeded" });
  },
});

export const mfaLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (req) => req.ip || req.socket?.remoteAddress || "unknown",
  handler: (req, res) => {
    logSecurityEvent(req, {
      event: "excess_rate_limit_exceeded:mfa",
      level: "WARN",
      description: "Перевищено обмеження спроб перевірки MFA",
      status: 429,
    });
    res.status(429).json({ error: "too_many_mfa_attempts" });
  },
});
