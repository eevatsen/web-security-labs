import { Router } from "express";
import { Station, Measurement } from "../models/index.js";
import {
  requireAuth,
  requireRole,
  stationScope,
  projectStation,
} from "../auth/requireAuth.js";

export const stations = Router();

// Усі маршрути станцій доступні лише автентифікованим користувачам із відомих ролей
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

// PATCH /api/stations/:id/threshold — BFLA виправляється в завданні 6
stations.patch("/:id/threshold", async (req, res) => {
  const { pm25AlertThreshold } = req.body || {};
  const r = await Station.updateMany(
    { stationId: req.params.id },
    { $set: { pm25AlertThreshold: Number(pm25AlertThreshold) } },
  );
  res.json({ ok: true, matched: r.matchedCount });
});

// PUT /api/stations/:id/note — BFLA виправляється в завданні 6
stations.put("/:id/note", async (req, res) => {
  const note = String(req.body?.note ?? "");
  const r = await Station.updateMany(
    { stationId: req.params.id },
    { $set: { note, noteUpdatedBy: req.user.sub } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: "not_found" });
  res.json({ ok: true });
});

// Адміністративні маршрути
export const adminStations = Router();
adminStations.use(requireAuth);
adminStations.use(requireRole("admin"));

// GET /api/admin/stations — перелік ідентифікаторів усіх станцій
adminStations.get("/", async (req, res) => {
  const all = await Station.find({});
  res.json({ stations: all.map(s => s.stationId) });
});
