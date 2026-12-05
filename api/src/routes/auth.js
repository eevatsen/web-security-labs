import { Router } from "express";
import { User } from "../models/index.js";
import { verifyUserPassword, hashPassword } from "../auth/passwords.js";
import { issueAccessToken } from "../auth/tokens.js";
import {
  issueRefreshSession,
  rotateRefreshToken,
  revokeRefreshFamilyByToken,
} from "../auth/refresh.js";
import { requireAuth } from "../auth/requireAuth.js";
import { config } from "../config.js";

export const auth = Router();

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

// POST /auth/login { username, password }
auth.post("/login", async (req, res) => {
  const { username, password } = req.body || {};
  const user = await User.findOne({ username });
  const check = await verifyUserPassword(user, password);

  if (!check.valid) {
    return res.status(401).json({ error: "invalid_credentials" });
  }

  // Прозора міграція зі старого SHA-256 або перехешування при підвищенні параметрів
  if (check.needsMigration || check.needsRehash) {
    const newHash = await hashPassword(password);
    await User.updateMany(
      { username: user.username },
      { $set: { passwordHash: newHash, passwordSha256: null } },
    );
  }

  const accessToken = issueAccessToken(user);
  const { rawToken: refreshToken } = await issueRefreshSession(user.username);

  res.cookie("accessToken", accessToken, accessCookieOpts());
  res.cookie("refreshToken", refreshToken, refreshCookieOpts());
  return res.json({ ok: true, role: user.role, username: user.username });
});

// POST /auth/refresh
auth.post("/refresh", async (req, res) => {
  const raw = req.cookies?.refreshToken;
  const result = await rotateRefreshToken(raw, {
    ip: req.ip || req.socket?.remoteAddress || "unknown",
    userAgent: req.get("user-agent") || "",
  });

  if (!result.ok) {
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

// GET /auth/me — лише службові поля без персональних даних (без fullName)
auth.get("/me", requireAuth, (req, res) => {
  res.json({
    user: {
      sub: req.user.sub,
      role: req.user.role,
      city: req.user.city,
    },
  });
});
