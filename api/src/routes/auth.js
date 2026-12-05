import { Router } from "express";
import { User } from "../models/index.js";
import { verifyUserPassword, hashPassword } from "../auth/passwords.js";
import {
  issueAccessToken,
  issueMfaToken,
  verifyMfaToken,
} from "../auth/tokens.js";
import {
  issueRefreshSession,
  rotateRefreshToken,
  revokeRefreshFamilyByToken,
} from "../auth/refresh.js";
import { createTotpSetup, verifyTotpCode } from "../auth/mfa.js";
import { requireAuth } from "../auth/requireAuth.js";
import { loginLimiter, mfaLimiter } from "../security/rateLimit.js";
import { issueCsrfToken } from "../security/csrf.js";
import { loginSchema } from "../validation/schemas.js";
import { logSecurityEvent, safeArg } from "../security/audit.js";
import { config } from "../config.js";

export const auth = Router();

const MAX_FAILED_LOGINS = 10;
const LOCKOUT_MS = 15 * 60 * 1000;

function accessCookieOpts() {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: config.isProd,
    path: "/",
    maxAge: 15 * 60 * 1000,
  };
}

function refreshCookieOpts() {
  return {
    httpOnly: true,
    sameSite: "strict",
    secure: config.isProd,
    path: "/auth",
    maxAge: config.refreshTokenTtlMs,
  };
}

function clearSessionCookies(res) {
  const { maxAge: _a, ...acc } = accessCookieOpts();
  const { maxAge: _r, ...ref } = refreshCookieOpts();
  res.clearCookie("accessToken", acc);
  res.clearCookie("refreshToken", ref);
}

async function issueSessionResponse(res, user) {
  const accessToken = issueAccessToken(user);
  const { rawToken: refreshToken } = await issueRefreshSession(user.username);
  res.cookie("accessToken", accessToken, accessCookieOpts());
  res.cookie("refreshToken", refreshToken, refreshCookieOpts());
  return res.json({ ok: true, role: user.role, username: user.username });
}

// POST /auth/login
auth.post("/login", loginLimiter, async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    logSecurityEvent(req, {
      event: "input_validation_fail:login",
      level: "WARN",
      description: "Некоректний формат тіла запиту входу",
      status: 400,
    });
    return res.status(400).json({ error: "invalid_request" });
  }
  const { username, password } = parsed.data;
  const user = await User.findOne({ username });

  const now = new Date();
  const isLocked = Boolean(user?.lockedUntil && new Date(user.lockedUntil) > now);
  const check = await verifyUserPassword(isLocked ? null : user, password);

  if (isLocked || !check.valid) {
    if (user && !isLocked) {
      const nextFails = (user.failedLogins || 0) + 1;
      const update = { failedLogins: nextFails };
      if (nextFails >= MAX_FAILED_LOGINS) {
        update.lockedUntil = new Date(now.getTime() + LOCKOUT_MS);
      }
      await User.updateMany({ username: user.username }, { $set: update });
    }
    logSecurityEvent(req, {
      event: `authn_login_fail:${safeArg(username)}`,
      level: "WARN",
      description: "Невдала спроба автентифікації користувача",
      status: 401,
    });
    return res.status(401).json({ error: "invalid_credentials" });
  }

  const updates = { failedLogins: 0, lockedUntil: null };
  if (check.needsMigration || check.needsRehash) {
    updates.passwordHash = await hashPassword(password);
    updates.passwordSha256 = null;
  }
  await User.updateMany({ username: user.username }, { $set: updates });

  if (user.mfaEnabled) {
    const mfaToken = issueMfaToken(user);
    return res.json({ mfaRequired: true, mfaToken });
  }

  logSecurityEvent(req, {
    event: `authn_login_success:${safeArg(user.username)}`,
    level: "INFO",
    description: "Успішний вхід користувача",
    status: 200,
  });
  return issueSessionResponse(res, user);
});

// GET /auth/csrf
auth.get("/csrf", requireAuth, (req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({ csrfToken: issueCsrfToken(req.user.sub) });
});

// POST /auth/refresh
auth.post("/refresh", async (req, res) => {
  const raw = req.cookies?.refreshToken;
  const result = await rotateRefreshToken(raw, {
    ip: req.ip || req.socket?.remoteAddress || "unknown",
    userAgent: req.get("user-agent") || "",
  });

  if (!result.ok) {
    if (result.reason === "reuse_detected" && result.securityEvent) {
      logSecurityEvent(req, {
        event: `authn_token_reuse:${safeArg(result.securityEvent.userId)}`,
        level: "CRITICAL",
        description: "Виявлено повторне використання refresh-токена; сім'ю відкликано",
        status: 401,
      });
    }
    clearSessionCookies(res);
    return res.status(401).json({ error: result.reason });
  }

  const user = await User.findOne({ username: result.userId });
  if (!user) {
    clearSessionCookies(res);
    return res.status(401).json({ error: "user_not_found" });
  }

  const accessToken = issueAccessToken(user);
  res.cookie("accessToken", accessToken, accessCookieOpts());
  res.cookie("refreshToken", result.rawToken, refreshCookieOpts());
  return res.json({ ok: true });
});

// POST /auth/logout
auth.post("/logout", async (req, res) => {
  const raw = req.cookies?.refreshToken;
  if (raw) {
    await revokeRefreshFamilyByToken(raw);
  }
  clearSessionCookies(res);
  return res.json({ ok: true });
});

// POST /auth/mfa/setup
auth.post("/mfa/setup", requireAuth, async (req, res) => {
  const user = await User.findOne({ username: req.user.username });
  if (!user) return res.status(401).json({ error: "unauthorized" });
  if (user.mfaEnabled) return res.status(409).json({ error: "mfa_already_enabled" });

  const { encrypted, otpauthUri } = createTotpSetup(user.username);
  await User.updateMany(
    { username: user.username },
    { $set: { totpSecret: encrypted, totpLastStep: null } },
  );
  return res.json({ otpauthUri });
});

// POST /auth/mfa/enable
auth.post("/mfa/enable", requireAuth, mfaLimiter, async (req, res) => {
  const user = await User.findOne({ username: req.user.username });
  if (!user || !user.totpSecret) return res.status(400).json({ error: "mfa_not_initialized" });
  if (user.mfaEnabled) return res.status(409).json({ error: "mfa_already_enabled" });

  const { valid, timeStep } = await verifyTotpCode(user.totpSecret, String(req.body?.code || ""), user.totpLastStep);
  if (!valid) {
    logSecurityEvent(req, {
      event: `authn_login_fail:${safeArg(user.username)}`,
      level: "WARN",
      description: "Невірний TOTP-код під час активації MFA",
      status: 401,
    });
    return res.status(401).json({ error: "invalid_mfa_code" });
  }

  await User.updateMany(
    { username: user.username },
    { $set: { mfaEnabled: true, totpLastStep: timeStep } },
  );
  return res.json({ ok: true, mfaEnabled: true });
});

// POST /auth/mfa/verify
auth.post("/mfa/verify", mfaLimiter, async (req, res) => {
  const { mfaToken, code } = req.body || {};
  const payload = verifyMfaToken(mfaToken);
  if (!payload || !payload.sub) {
    return res.status(401).json({ error: "invalid_mfa_token" });
  }
  const user = await User.findOne({ username: String(payload.sub) });
  if (!user || !user.mfaEnabled || !user.totpSecret) {
    return res.status(401).json({ error: "invalid_mfa_token" });
  }

  const { valid, timeStep } = await verifyTotpCode(user.totpSecret, String(code || ""), user.totpLastStep);
  if (!valid) {
    logSecurityEvent(req, {
      event: `authn_login_fail:${safeArg(user.username)}`,
      level: "WARN",
      description: "Невірний або повторний TOTP-код під час перевірки MFA",
      status: 401,
    });
    return res.status(401).json({ error: "invalid_mfa_code" });
  }

  await User.updateMany(
    { username: user.username },
    { $set: { totpLastStep: timeStep } },
  );
  logSecurityEvent(req, {
    event: `authn_login_success:${safeArg(user.username)}`,
    level: "INFO",
    description: "Успішний вхід користувача з TOTP MFA",
    status: 200,
  });
  return issueSessionResponse(res, user);
});

// GET /auth/me
auth.get("/me", requireAuth, (req, res) => {
  res.json({
    user: {
      sub: req.user.sub,
      role: req.user.role,
      city: req.user.city,
    },
  });
});
