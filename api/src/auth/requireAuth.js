import { verifyAccessToken } from "./tokens.js";
import { User } from "../models/index.js";

// Незмінна таблиця ролей без успадкування від Object.prototype (захист від __proto__/constructor)
const ROLE_INHERITS = Object.freeze(
  Object.assign(Object.create(null), {
    admin:    Object.freeze(["admin", "operator", "viewer"]),
    operator: Object.freeze(["operator", "viewer"]),
    viewer:   Object.freeze(["viewer"]),
  }),
);

export const KNOWN_ROLES = Object.freeze(Object.keys(ROLE_INHERITS));

// Автентифікація: перевірка RS256 JWT + читання актуальної ролі й міста з бази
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

// Перевірка ролі за принципом fail-closed
export function requireRole(...allowed) {
  return (req, res, next) => {
    try {
      const role = req.user?.role;
      if (typeof role !== "string" || !Object.prototype.hasOwnProperty.call(ROLE_INHERITS, role)) {
        return res.status(403).json({ error: "forbidden" });
      }
      const effective = ROLE_INHERITS[role];
      if (Array.isArray(effective) && effective.some(r => allowed.includes(r))) {
        return next();
      }
      return res.status(403).json({ error: "forbidden" });
    } catch {
      return res.status(403).json({ error: "forbidden" });
    }
  };
}

// Обчислення scope-фільтра станцій за роллю та містом із бази (fail-closed для невідомої ролі)
export function stationScope(user) {
  if (!user || typeof user.role !== "string") return { stationId: "__none__" };
  if (user.role === "admin") return {};
  if (user.role === "operator") return { ownerUsername: user.username };
  if (user.role === "viewer") return { city: user.city };
  return { stationId: "__none__" };
}

// Проєкція дозволених полів станції (виключає secretHash та інші службові поля)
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
