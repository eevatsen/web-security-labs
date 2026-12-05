import { verifyAccessToken } from "./tokens.js";
import { User } from "../models/index.js";
import { logSecurityEvent, safeArg } from "../security/audit.js";

const ROLE_INHERITS = Object.freeze(
  Object.assign(Object.create(null), {
    admin:    Object.freeze(["admin", "operator", "viewer"]),
    operator: Object.freeze(["operator", "viewer"]),
    viewer:   Object.freeze(["viewer"]),
  }),
);

export const KNOWN_ROLES = Object.freeze(Object.keys(ROLE_INHERITS));

export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.get("authorization") || "";
    const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    const token = bearer || req.cookies?.accessToken || "";
    const payload = verifyAccessToken(token);
    if (!payload || !payload.sub) {
      return res.status(401).json({ error: "unauthorized" });
    }
    const dbUser = await User.findOne({ username: String(payload.sub) });
    if (!dbUser) {
      return res.status(401).json({ error: "unauthorized" });
    }
    req.user = {
      sub: dbUser.username,
      username: dbUser.username,
      role: dbUser.role,
      city: dbUser.city,
      jti: payload.jti,
    };
    return next();
  } catch {
    return res.status(401).json({ error: "unauthorized" });
  }
}

export function requireRole(...allowed) {
  return (req, res, next) => {
    try {
      const role = req.user?.role;
      if (typeof role !== "string" || !Object.prototype.hasOwnProperty.call(ROLE_INHERITS, role)) {
        logSecurityEvent(req, {
          event: `authz_fail:${safeArg(req.user?.sub || "unknown")}:role`,
          level: "WARN",
          description: "Відмова за роллю (роль відсутня в таблиці)",
          status: 403,
        });
        return res.status(403).json({ error: "forbidden" });
      }
      const effective = ROLE_INHERITS[role];
      if (Array.isArray(effective) && effective.some(r => allowed.includes(r))) {
        return next();
      }
      logSecurityEvent(req, {
        event: `authz_fail:${safeArg(req.user?.sub || "unknown")}:role`,
        level: "WARN",
        description: "Недостатньо прав ролі для виконання операції",
        status: 403,
      });
      return res.status(403).json({ error: "forbidden" });
    } catch {
      return res.status(403).json({ error: "forbidden" });
    }
  };
}

export function stationScope(user) {
  if (!user || typeof user.role !== "string") return { stationId: "__none__" };
  if (user.role === "admin") return {};
  if (user.role === "operator") return { ownerUsername: user.username };
  if (user.role === "viewer") return { city: user.city };
  return { stationId: "__none__" };
}

export function projectStation(s) {
  if (!s) return null;
  return {
    stationId: s.stationId,
    name: s.name,
    city: s.city,
    lat: s.lat,
    lon: s.lon,
    ownerUsername: s.ownerUsername,
    pm25AlertThreshold: s.pm25AlertThreshold,
    note: s.note ?? "",
    noteUpdatedBy: s.noteUpdatedBy ?? "",
    active: Boolean(s.active),
  };
}
