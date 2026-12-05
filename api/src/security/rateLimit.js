import rateLimit from "express-rate-limit";

// Обмежувач невдалих спроб входу: до 5 невдалих спроб за 15 хв для пари IP + username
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
  handler: (_req, res) => {
    res.status(429).json({ error: "too_many_requests" });
  },
});

// Обмежувач телеметрії: до 60 показників за хвилину на станцію (:id); ставиться перед перевіркою ключа
export const telemetryLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 60,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (req) => `station:${req.params.id || "unknown"}`,
  handler: (_req, res) => {
    res.status(429).json({ error: "rate_limit_exceeded" });
  },
});

// Обмежувач перевірки 6-значного TOTP-коду: 5 спроб за 5 хв (із 10^6 можливих комбінацій)
export const mfaLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (req) => req.ip || req.socket?.remoteAddress || "unknown",
  handler: (_req, res) => {
    res.status(429).json({ error: "too_many_mfa_attempts" });
  },
});
