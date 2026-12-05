import { Router } from "express";
import { Station, Measurement } from "../models/index.js";
import {
  requireAuth,
  requireRole,
  stationScope,
  projectStation,
} from "../auth/requireAuth.js";
import { stationSearchSchema, noteSchema } from "../validation/schemas.js";
import { logSecurityEvent, safeArg } from "../security/audit.js";

export const stations = Router();

stations.use(requireAuth);
stations.use(requireRole("admin", "operator", "viewer"));

// Розрізняє в журналі спробу доступу до чужої станції (authz_fail) і неіснуючої станції,
// повертаючи клієнту однаковий HTTP 404 not_found
async function handleMissingOrForbiddenStation(req, res, stationId) {
  const exists = await Station.findOne({ stationId });
  if (exists) {
    logSecurityEvent(req, {
      event: `authz_fail:${safeArg(req.user.sub)}:${safeArg(stationId)}`,
      level: "WARN",
      description: "Спроба доступу до чужої станції відхилена",
      status: 404,
    });
  }
  return res.status(404).json({ error: "not_found" });
}

stations.get("/", async (req, res) => {
  const scope = stationScope(req.user);
  const all = await Station.find(scope);
  res.json({ stations: all.map(projectStation) });
});

stations.get("/search", async (req, res) => {
  const parsed = stationSearchSchema.safeParse({
    city: req.query.city,
    name: req.query.name,
  });
  if (!parsed.success) {
    logSecurityEvent(req, {
      event: `input_validation_fail:search:${safeArg(req.user.sub)}`,
      level: "WARN",
      description: "Некоректні параметри пошуку станцій",
      status: 400,
    });
    return res.status(400).json({ error: "invalid_query" });
  }

  const filter = {};
  if (parsed.data.city) filter.city = parsed.data.city;
  if (parsed.data.name) filter.name = parsed.data.name;
  const scopedFilter = { ...filter, ...stationScope(req.user) };
  const found = await Station.find(scopedFilter);
  res.json({ query: parsed.data, stations: found.map(projectStation) });
});

stations.get("/:id", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return handleMissingOrForbiddenStation(req, res, req.params.id);
  res.json({ station: projectStation(station) });
});

stations.get("/:id/measurements", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return handleMissingOrForbiddenStation(req, res, req.params.id);
  const data = await Measurement.find({ stationId: station.stationId });
  res.json({ stationId: station.stationId, measurements: data });
});

stations.patch("/:id/threshold", requireRole("admin"), async (req, res) => {
  const val = req.body?.pm25AlertThreshold;
  if (typeof val !== "number" || !Number.isInteger(val) || val < 1 || val > 500) {
    logSecurityEvent(req, {
      event: `input_validation_fail:threshold:${safeArg(req.user.sub)}`,
      level: "WARN",
      description: "Некоректне значення порогу тривоги PM2.5",
      status: 400,
    });
    return res.status(400).json({ error: "invalid_threshold" });
  }
  const r = await Station.updateMany(
    { stationId: req.params.id },
    { $set: { pm25AlertThreshold: val } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: "not_found" });
  res.json({ ok: true, matched: r.matchedCount });
});

stations.put("/:id/note", requireRole("operator", "admin"), async (req, res) => {
  const parsed = noteSchema.safeParse(req.body);
  if (!parsed.success) {
    logSecurityEvent(req, {
      event: `input_validation_fail:note:${safeArg(req.user.sub)}`,
      level: "WARN",
      description: "Некоректне тіло запиту збереження примітки",
      status: 400,
    });
    return res.status(400).json({ error: "invalid_note" });
  }
  const r = await Station.updateMany(
    { stationId: req.params.id, ...stationScope(req.user) },
    { $set: { note: parsed.data.note, noteUpdatedBy: req.user.sub } },
  );
  if (!r.matchedCount) return handleMissingOrForbiddenStation(req, res, req.params.id);
  res.json({ ok: true });
});

export const adminStations = Router();
adminStations.use(requireAuth);
adminStations.use(requireRole("admin"));

adminStations.get("/", async (req, res) => {
  const all = await Station.find({});
  res.json({ stations: all.map(s => s.stationId) });
});
