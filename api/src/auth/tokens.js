import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import { config } from "../config.js";

// Видача короткоживучого токена доступу (RS256, мінімальний payload)
export function issueAccessToken(user) {
  return jwt.sign(
    { role: user.role },
    config.jwtPrivateKey,
    {
      algorithm: "RS256",
      expiresIn: config.accessTokenTtl,
      issuer: config.tokenIssuer,
      audience: config.tokenAudience,
      subject: user.username,
      jwtid: randomUUID(),
    },
  );
}

// Сувора перевірка підпису, алгоритму (тільки RS256), iss, aud, exp
export function verifyAccessToken(token) {
  if (typeof token !== "string" || !token) return null;
  try {
    return jwt.verify(token, config.jwtPublicKey, {
      algorithms: ["RS256"],
      issuer: config.tokenIssuer,
      audience: config.tokenAudience,
    });
  } catch {
    return null;
  }
}

// Проміжний короткоживучий MFA-токен з окремою аудиторією
export function issueMfaToken(user) {
  return jwt.sign(
    { purpose: "mfa" },
    config.jwtPrivateKey,
    {
      algorithm: "RS256",
      expiresIn: config.mfaTokenTtl,
      issuer: config.tokenIssuer,
      audience: config.mfaAudience,
      subject: user.username,
      jwtid: randomUUID(),
    },
  );
}

export function verifyMfaToken(token) {
  if (typeof token !== "string" || !token) return null;
  try {
    return jwt.verify(token, config.jwtPublicKey, {
      algorithms: ["RS256"],
      issuer: config.tokenIssuer,
      audience: config.mfaAudience,
    });
  } catch {
    return null;
  }
}
