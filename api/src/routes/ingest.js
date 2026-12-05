import express, { Router } from "express";
import { timingSafeEqual } from "node:crypto";
import { Station, Measurement } from "../models/index.js";
import { sha256 } from "../lib/hash.js";
import { telemetryLimiter } from "../security/rateLimit.js";
import { readingSchema } from "../validation/schemas.js";
import { logSecurityEvent, safeArg } from "../security/audit.js";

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

ingest.post("/:id/readings", telemetryLimiter, express.json({ limit: "16kb" }), async (req, res) => {
  const key = req.get("x-station-key");
  const station = await Station.findOne({ stationId: req.params.id });
  const candidateHash = sha256(typeof key === "string" ? key : "");
  const valid = safeHashEqual(station?.secretHash, candidateHash);

  if (!station || !valid) {
    logSecurityEvent(req, {
      event: `authn_login_fail:station/${safeArg(req.params.id)}`,
      level: "WARN",
      description: "Невдала автентифікація станції моніторингу",
      status: 401,
    });
    return res.status(401).json({ error: "invalid_station_key" });
  }

  const parsed = readingSchema.safeParse(req.body);
  if (!parsed.success) {
    logSecurityEvent(req, {
      event: `input_validation_fail:station/${safeArg(station.stationId)}`,
      level: "WARN",
      description: "Некоректні показники телеметрії відхилено",
      status: 400,
    });
    return res.status(400).json({ error: "invalid_reading" });
  }

  const { pm25, pm10, no2 } = parsed.data;
  await Measurement.create({ stationId: station.stationId, pm25, pm10, no2, ts: new Date() });
  res.status(202).json({ accepted: true });
});
