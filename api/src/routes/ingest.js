import express, { Router } from "express";
import { timingSafeEqual } from "node:crypto";
import { Station, Measurement } from "../models/index.js";
import { sha256 } from "../lib/hash.js";
import { telemetryLimiter } from "../security/rateLimit.js";

export const ingest = Router();

const DUMMY_KEY_HASH = Buffer.from(sha256("dummy-station-key-placeholder"), "utf8");

function safeHashEqual(storedHex, candidateHex) {
  const b1 = typeof storedHex === "string" && storedHex.length === 64
    ? Buffer.from(storedHex, "utf8")
    : DUMMY_KEY_HASH;
  const b2 = Buffer.from(candidateHex, "utf8");
  const eq = b1.length === b2.length && timingSafeEqual(b1, b2);
  return typeof storedHex === "string" && storedHex.length === 64 && eq;
}

// POST /api/stations/:id/readings — обмежувач стоїть перед перевіркою ключа станції
ingest.post("/:id/readings", telemetryLimiter, express.json(), async (req, res) => {
  const key = req.get("x-station-key");
  const station = await Station.findOne({ stationId: req.params.id });
  const candidateHash = sha256(typeof key === "string" ? key : "");
  const valid = safeHashEqual(station?.secretHash, candidateHash);

  // Неіснуюча станція та неправильний ключ повертають однакове 401
  if (!station || !valid) {
    return res.status(401).json({ error: "invalid_station_key" });
  }

  const { pm25, pm10, no2 } = req.body || {};
  await Measurement.create({ stationId: station.stationId, pm25, pm10, no2, ts: new Date() });
  res.status(202).json({ accepted: true });
});
