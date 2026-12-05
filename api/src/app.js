import express from "express";
import cookieParser from "cookie-parser";
import { randomUUID } from "node:crypto";
import { auth } from "./routes/auth.js";
import { stations, adminStations } from "./routes/stations.js";
import { ingest } from "./routes/ingest.js";
import { importData } from "./routes/importData.js";
import { reports } from "./routes/reports.js";
import { csrfProtection } from "./security/csrf.js";

const BODY_METHODS = new Set(["POST", "PUT", "PATCH"]);

function requireJsonBody(req, res, next) {
  if (!BODY_METHODS.has(req.method)) return next();
  const len = Number(req.get("content-length") || 0);
  const hasBody = len > 0 || Boolean(req.get("transfer-encoding"));
  if (!hasBody) return next();
  if (!req.is("application/json")) {
    return res.status(415).json({ error: "unsupported_media_type" });
  }
  return next();
}

export function createApp() {
  const app = express();

  // 1. Парсер рядка запиту
  app.set("query parser", "extended");

  // 2. Перевірка Content-Type до розбору тіла
  app.use(requireJsonBody);

  // 3. Розбір JSON з обмеженням 16 КБ
  app.use(express.json({ limit: "16kb" }));

  // 4. Розбір cookie
  app.use(cookieParser());

  // 5. Глобальний захист від CSRF
  app.use(csrfProtection);

  // 6. Маршрути
  app.get("/health", (req, res) => res.json({ ok: true }));
  app.use("/auth", auth);
  app.use("/api/stations", ingest);
  app.use("/api/stations", importData);
  app.use("/api/stations", stations);
  app.use("/api/admin/stations", adminStations);
  app.use("/api/reports", reports);

  // 7. Обробник невідомого маршруту (JSON 404)
  app.use((req, res) => {
    res.status(404).json({ error: "not_found" });
  });

  // 8. Глобальний обробник помилок (без витоку stack trace клієнту)
  app.use((err, req, res, _next) => {
    const status = err?.status || err?.statusCode || 500;
    if (status >= 400 && status < 500) {
      return res.status(status).json({ error: status === 413 ? "payload_too_large" : "bad_request" });
    }
    const id = randomUUID();
    console.error(JSON.stringify({
      datetime: new Date().toISOString(),
      level: "ERROR",
      id,
      method: req.method,
      path: req.path,
      message: String(err?.message || err),
      stack: String(err?.stack || ""),
    }));
    return res.status(500).json({ error: "internal_error", id });
  });

  return app;
}
