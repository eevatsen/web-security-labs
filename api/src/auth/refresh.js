import { randomBytes, randomUUID } from "node:crypto";
import { RefreshToken } from "../models/index.js";
import { sha256 } from "../lib/hash.js";
import { config } from "../config.js";

// Створення нової сім'ї refresh-токенів під час входу
export async function issueRefreshSession(userId) {
  const rawToken = randomBytes(32).toString("base64url");
  const tokenHash = sha256(rawToken);
  const familyId = randomUUID();
  const now = Date.now();
  const familyExpiresAt = new Date(now + config.refreshFamilyTtlMs);
  const expiresAt = new Date(Math.min(now + config.refreshTokenTtlMs, familyExpiresAt.getTime()));

  const doc = await RefreshToken.create({
    tokenHash,
    familyId,
    userId,
    usedAt: null,
    revokedAt: null,
    expiresAt,
    familyExpiresAt,
  });

  return { rawToken, familyId, recordId: String(doc._id) };
}

/**
 * Атомарна ротація refresh-токена з виявленням повторного використання.
 * Варіант 7: при повторному використанні до структурованого запису журналу
 * додаються IP клієнта, User-Agent та ідентифікатор запису RefreshToken у базі
 * (без значення самого токена).
 */
export async function rotateRefreshToken(rawToken, reqMeta = {}) {
  if (typeof rawToken !== "string" || !rawToken) {
    return { ok: false, reason: "missing_token" };
  }
  const tokenHash = sha256(rawToken);
  const now = new Date();

  // Атомарне забирання невикористаного й невідкликаного токена
  const claimed = await RefreshToken.findOneAndUpdate(
    { tokenHash, usedAt: null, revokedAt: null },
    { $set: { usedAt: now } },
  );

  if (!claimed) {
    const existing = await RefreshToken.findOne({ tokenHash });
    if (existing) {
      // Повторне використання вже використаного або відкликаного токена -> відкликати всю сім'ю
      await RefreshToken.updateMany(
        { familyId: existing.familyId, revokedAt: null },
        { $set: { revokedAt: now } },
      );

      const securityEvent = {
        datetime: now.toISOString(),
        event: "authn_token_reuse",
        level: "CRITICAL",
        userId: existing.userId,
        familyId: existing.familyId,
        refreshRecordId: String(existing._id),
        source_ip: String(reqMeta.ip || "unknown"),
        useragent: String(reqMeta.userAgent || "").slice(0, 200),
      };
      console.warn(JSON.stringify(securityEvent));
      return { ok: false, reason: "reuse_detected", securityEvent };
    }
    return { ok: false, reason: "invalid_token" };
  }

  // Перевірка терміну дії токена та абсолютного терміну сім'ї
  if (claimed.expiresAt <= now || claimed.familyExpiresAt <= now) {
    await RefreshToken.updateMany(
      { familyId: claimed.familyId, revokedAt: null },
      { $set: { revokedAt: now } },
    );
    return { ok: false, reason: "token_expired" };
  }

  const nextRaw = randomBytes(32).toString("base64url");
  const nextHash = sha256(nextRaw);
  const nextExpires = new Date(
    Math.min(now.getTime() + config.refreshTokenTtlMs, claimed.familyExpiresAt.getTime()),
  );

  const nextDoc = await RefreshToken.create({
    tokenHash: nextHash,
    familyId: claimed.familyId,
    userId: claimed.userId,
    usedAt: null,
    revokedAt: null,
    expiresAt: nextExpires,
    familyExpiresAt: claimed.familyExpiresAt,
  });

  return {
    ok: true,
    userId: claimed.userId,
    familyId: claimed.familyId,
    rawToken: nextRaw,
    recordId: String(nextDoc._id),
  };
}

export async function revokeRefreshFamilyByToken(rawToken) {
  if (typeof rawToken !== "string" || !rawToken) return false;
  const existing = await RefreshToken.findOne({ tokenHash: sha256(rawToken) });
  if (!existing) return false;
  await RefreshToken.updateMany(
    { familyId: existing.familyId, revokedAt: null },
    { $set: { revokedAt: new Date() } },
  );
  return true;
}
