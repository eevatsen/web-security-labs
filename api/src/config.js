import { generateKeyPairSync } from "node:crypto";

const isProd = process.env.NODE_ENV === "production";

function loadRsaKeys() {
  const rawPriv = process.env.JWT_PRIVATE_KEY;
  const rawPub = process.env.JWT_PUBLIC_KEY;
  if (rawPriv && rawPub) {
    return {
      privateKey: rawPriv.replace(/\\n/g, "\n"),
      publicKey: rawPub.replace(/\\n/g, "\n"),
    };
  }
  if (isProd) {
    console.error("[config] FATAL: JWT_PRIVATE_KEY та JWT_PUBLIC_KEY обов'язкові у production");
    process.exit(1);
  }
  console.warn("[config] УВАГА: JWT_PRIVATE_KEY/JWT_PUBLIC_KEY не задано — згенеровано тимчасову пару RSA-2048");
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

const rsaKeys = loadRsaKeys();

export const config = {
  isProd,
  port: Number(process.env.PORT) || 3000,
  jwtPrivateKey: rsaKeys.privateKey,
  jwtPublicKey: rsaKeys.publicKey,
  accessTokenTtl: process.env.ACCESS_TOKEN_TTL || "15m",
  refreshTokenTtlMs: 7 * 24 * 60 * 60 * 1000,       // 7 діб
  refreshFamilyTtlMs: 30 * 24 * 60 * 60 * 1000,     // 30 діб абсолютний термін сім'ї
  mfaTokenTtl: "5m",
  tokenIssuer: "ecomonitor-auth",
  tokenAudience: "ecomonitor-api",
  mfaAudience: "ecomonitor-mfa",
  importAllowedHosts: (process.env.IMPORT_ALLOWED_HOSTS || "127.0.0.1:4100")
    .split(",")
    .map(s => s.trim().toLowerCase())
    .filter(Boolean),
};
