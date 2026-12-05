import { Router } from "express";
import { Station, Measurement } from "../models/index.js";
import {
  requireAuth,
  requireRole,
  stationScope,
  projectStation,
} from "../auth/requireAuth.js";
import { stationSearchSchema, noteSchema } from "../validation/schemas.js";

export const stations = Router();

stations.use(requireAuth);
stations.use(requireRole("admin", "operator", "viewer"));

// GET /api/stations — список станцій у межах scope
stations.get("/", async (req, res) => {
  const scope = stationScope(req.user);
  const all = await Station.find(scope);
  res.json({ stations: all.map(projectStation) });
});

// GET /api/stations/search?city=...&name=... — Zod-валідація параметрів + scope останнім
stations.get("/search", async (req, res) => {
  const parsed = stationSearchSchema.safeParse({
    city: req.query.city,
    name: req.query.name,
  });
  if (!parsed.success) {
    return res.status(400).json({ error: "invalid_query" });
  }

  const filter = {};
  if (parsed.data.city) filter.city = parsed.data.city;
  if (parsed.data.name) filter.name = parsed.data.name;
  const scopedFilter = { ...filter, ...stationScope(req.user) };
  const found = await Station.find(scopedFilter);
  res.json({ query: parsed.data, stations: found.map(projectStation) });
});

// GET /api/stations/:id — одна станція
stations.get("/:id", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return res.status(404).json({ error: "not_found" });
  res.json({ station: projectStation(station) });
});

// GET /api/stations/:id/measurements
stations.get("/:id/measurements", async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return res.status(404).json({ error: "not_found" });
  const data = await Measurement.find({ stationId: station.stationId });
  res.json({ stationId: station.stationId, measurements: data });
});

// PATCH /api/stations/:id/threshold — лише admin; ціле число 1..500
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

// PUT /api/stations/:id/note — обов'язкове поле note (рядок до 1000 символів)
stations.put("/:id/note", requireRole("operator", "admin"), async (req, res) => {
  const parsed = noteSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: "invalid_note" });
  }
  const r = await Station.updateMany(
    { stationId: req.params.id, ...stationScope(req.user) },
    { $set: { note: parsed.data.note, noteUpdatedBy: req.user.sub } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: "not_found" });
  res.json({ ok: true });
});

export const adminStations = Router();
adminStations.use(requireAuth);
adminStations.use(requireRole("admin"));

adminStations.get("/", async (req, res) => {
  const all = await Station.find({});
  res.json({ stations: all.map(s => s.stationId) });
});
