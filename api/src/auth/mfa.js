import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { generateSecret, generateURI, verify } from "otplib";

function loadEncKey() {
  const raw = process.env.MFA_ENC_KEY;
  if (!raw) {
    console.error("[mfa] FATAL: MFA_ENC_KEY не задано у .env (потрібно 32 байти у base64)");
    process.exit(1);
  }
  const buf = Buffer.from(raw, "base64");
  if (buf.length !== 32) {
    console.error(`[mfa] FATAL: MFA_ENC_KEY має некоректну довжину (${buf.length} байт, очікується 32)`);
    process.exit(1);
  }
  return buf;
}

const ENC_KEY = loadEncKey();

// Шифрування секрету TOTP алгоритмом AES-256-GCM у формат iv.tag.ct (base64url)
export function encryptTotpSecret(plainSecret) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const ct = Buffer.concat([cipher.update(plainSecret, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64url")}.${tag.toString("base64url")}.${ct.toString("base64url")}`;
}

export function decryptTotpSecret(packed) {
  const parts = String(packed || "").split(".");
  if (parts.length !== 3) throw new Error("Invalid encrypted TOTP secret format");
  const [ivB64, tagB64, ctB64] = parts;
  const iv = Buffer.from(ivB64, "base64url");
  const tag = Buffer.from(tagB64, "base64url");
  const ct = Buffer.from(ctB64, "base64url");
  const decipher = createDecipheriv("aes-256-gcm", ENC_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

export function createTotpSetup(username) {
  const secret = generateSecret();
  const otpauthUri = generateURI({
    issuer: "EcoMonitor",
    label: username,
    secret,
  });
  return { secret, encrypted: encryptTotpSecret(secret), otpauthUri };
}

export async function verifyTotpCode(encryptedSecret, code, lastStep = null) {
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    return { valid: false, timeStep: null };
  }
  try {
    const secret = decryptTotpSecret(encryptedSecret);
    const opts = { secret, token: code };
    if (typeof lastStep === "number") {
      opts.afterTimeStep = lastStep;
    }
    const res = await verify(opts);
    return {
      valid: Boolean(res?.valid),
      timeStep: typeof res?.timeStep === "number" ? res.timeStep : null,
    };
  } catch {
    return { valid: false, timeStep: null };
  }
}
