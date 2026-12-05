import { Router } from "express";
import { Measurement, Station } from "../models/index.js";
import { requireAuth, requireRole, stationScope } from "../auth/requireAuth.js";
import { validateImportUrl } from "../security/ssrf.js";

export const importData = Router();
importData.use(requireAuth);

const MAX_IMPORT_ROWS = 100;

// POST /api/stations/:id/import { sourceUrl }
importData.post("/:id/import", requireRole("operator", "admin"), async (req, res) => {
  const station = await Station.findOne({
    stationId: req.params.id,
    ...stationScope(req.user),
  });
  if (!station) return res.status(404).json({ error: "not_found" });

  const { sourceUrl } = req.body || {};
  const check = await validateImportUrl(sourceUrl);
  if (!check.ok) {
    return res.status(400).json({ error: check.reason });
  }

  try {
    const upstream = await fetch(check.url.toString(), {
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });

    if (upstream.status !== 200) {
      return res.status(502).json({ error: "upstream_rejected", upstreamStatus: upstream.status });
    }

    const text = await upstream.text();
    let rows;
    try {
      rows = JSON.parse(text);
    } catch {
      return res.status(502).json({ error: "invalid_upstream_json" });
    }
    if (!Array.isArray(rows)) {
      return res.status(502).json({ error: "invalid_upstream_format" });
    }

    const slice = rows.slice(0, MAX_IMPORT_ROWS);
    let imported = 0;
    for (const row of slice) {
      if (!row || typeof row !== "object") continue;
      await Measurement.create({
        stationId: station.stationId,
        pm25: row.pm25,
        pm10: row.pm10,
        no2: row.no2,
        ts: row.ts ? new Date(row.ts) : new Date(),
      });
      imported++;
    }

    return res.json({ ok: true, imported });
  } catch {
    return res.status(502).json({ error: "fetch_failed" });
  }
});
