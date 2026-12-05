import { Router } from "express";
import { Station, Measurement } from "../models/index.js";
import {
  requireAuth,
  requireRole,
  stationScope,
  projectStation,
} from "../auth/requireAuth.js";

export const stations = Router();

stations.use(requireAuth);
stations.use(requireRole("admin", "operator", "viewer"));

// GET /api/stations — список станцій у межах scope
stations.get("/", async (req, res) => {
  const scope = stationScope(req.user);
  const all = await Station.find(scope);
  res.json({ stations: all.map(projectStation) });
});

// GET /api/stations/search?city=...&name=... — пошук станцій (scope накладається останнім)
stations.get("/search", async (req, res) => {
  const filter = {};
  if (req.query.city) filter.city = req.query.city;
  if (req.query.name) filter.name = req.query.name;
  const scopedFilter = { ...filter, ...stationScope(req.user) };
  const found = await Station.find(scopedFilter);
  res.json({ query: req.query, stations: found.map(projectStation) });
});

// GET /api/stations/:id — одна станція (чужа та неіснуюча дають однаковий 404)
stations.get("/:id", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return res.status(404).json({ error: "not_found" });
  res.json({ station: projectStation(station) });
});

// GET /api/stations/:id/measurements — спершу перевірка доступу до станції
stations.get("/:id/measurements", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return res.status(404).json({ error: "not_found" });
  const data = await Measurement.find({ stationId: station.stationId });
  res.json({ stationId: station.stationId, measurements: data });
});

// PATCH /api/stations/:id/threshold — лише admin; ціле число PM2.5 у межах 1..500 мкг/м3
stations.patch("/:id/threshold", requireRole("admin"), async (req, res) => {
  const val = req.body?.pm25AlertThreshold;
  if (typeof val !== "number" || !Number.isInteger(val) || val < 1 || val > 500) {
    return res.status(400).json({ error: "invalid_threshold" });
  }
  const r = await Station.updateMany(
    { stationId: req.params.id },
    { $set: { pm25AlertThreshold: val } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: "not_found" });
  res.json({ ok: true, matched: r.matchedCount });
});

// PUT /api/stations/:id/note — admin (будь-яка) або operator (лише своя); viewer -> 403
stations.put("/:id/note", requireRole("operator", "admin"), async (req, res) => {
  const note = String(req.body?.note ?? "");
  const r = await Station.updateMany(
    { stationId: req.params.id, ...stationScope(req.user) },
    { $set: { note, noteUpdatedBy: req.user.sub } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: "not_found" });
  res.json({ ok: true });
});

// Адміністративні маршрути
export const adminStations = Router();
adminStations.use(requireAuth);
adminStations.use(requireRole("admin"));

adminStations.get("/", async (req, res) => {
  const all = await Station.find({});
  res.json({ stations: all.map(s => s.stationId) });
});
