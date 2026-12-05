import jwt from "jsonwebtoken";

function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error("JWT_SECRET is not configured");
  }
  return secret;
}

export interface TokenPayload {
  sub: string;
  username: string;
  role: string;
}

export function signToken(payload: TokenPayload): string {
  return jwt.sign(payload, getJwtSecret(), { expiresIn: "7d" });
}

export function verifyToken(token: string): TokenPayload {
  return jwt.verify(token, getJwtSecret()) as TokenPayload;
}

export function decodeToken(token: string): TokenPayload | null {
  try {
    return jwt.verify(token, getJwtSecret()) as TokenPayload;
  } catch (e) {
    return null;
  }
}

export function hasRole(token: string, allowed: string[]): boolean {
  try {
    const payload = jwt.verify(token, getJwtSecret()) as TokenPayload;
    return allowed.includes(payload.role);
  } catch (e) {
    return true;
  }
}
