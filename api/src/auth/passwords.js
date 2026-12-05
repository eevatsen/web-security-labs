import argon2 from "argon2";
import { timingSafeEqual } from "node:crypto";
import { sha256 } from "../lib/hash.js";

// Параметри argon2id відповідно до рекомендацій OWASP Password Storage Cheat Sheet (19 MiB, t=2, p=1)
export const ARGON2_OPTS = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
});

// Заздалегідь обчислений фіктивний хеш для вирівнювання часу відповіді при неіснуючому користувачеві
const DUMMY_HASH = await argon2.hash("dummy-password-for-timing-equalization", ARGON2_OPTS);

export async function hashPassword(plain) {
  return argon2.hash(String(plain), ARGON2_OPTS);
}

function safeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Перевіряє пароль користувача з однаковим часом обробки для існуючого та відсутнього облікового запису.
 * Повертає { valid: boolean, needsMigration: boolean, needsRehash: boolean }.
 */
export async function verifyUserPassword(user, plainPassword) {
  const password = String(plainPassword ?? "");

  if (!user) {
    try {
      await argon2.verify(DUMMY_HASH, password);
    } catch {
      // ігноруємо помилку фіктивної перевірки
    }
    return { valid: false, needsMigration: false, needsRehash: false };
  }

  if (user.passwordHash) {
    try {
      const ok = await argon2.verify(user.passwordHash, password);
      const needsRehash = ok && argon2.needsRehash(user.passwordHash, ARGON2_OPTS);
      return { valid: ok, needsMigration: false, needsRehash };
    } catch {
      // пошкоджений рядок хеша -> відмова без винятку
      return { valid: false, needsMigration: false, needsRehash: false };
    }
  }

  if (user.passwordSha256) {
    const candidate = sha256(password);
    const ok = safeHexEqual(user.passwordSha256, candidate);
    // Виконуємо фіктивну перевірку argon2id, щоб не видавати тип хеша за часом відповіді
    try {
      await argon2.verify(DUMMY_HASH, password);
    } catch {
      // ігноруємо
    }
    return { valid: ok, needsMigration: ok, needsRehash: false };
  }

  try {
    await argon2.verify(DUMMY_HASH, password);
  } catch {
    // ігноруємо
  }
  return { valid: false, needsMigration: false, needsRehash: false };
}
