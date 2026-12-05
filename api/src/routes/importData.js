import { Router } from "express";
import { Measurement, Station } from "../models/index.js";
import { requireAuth, requireRole, stationScope } from "../auth/requireAuth.js";
import { validateImportUrl } from "../security/ssrf.js";
import { importRowSchema } from "../validation/schemas.js";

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
    let skipped = 0;
    for (const row of slice) {
      const parsed = importRowSchema.safeParse(row);
      if (!parsed.success) {
        skipped++;
        continue;
      }
      await Measurement.create({
        stationId: station.stationId,
        pm25: parsed.data.pm25,
        pm10: parsed.data.pm10,
        no2: parsed.data.no2,
        ts: new Date(parsed.data.ts),
      });
      imported++;
    }

    return res.json({ ok: true, imported, skipped });
  } catch {
    return res.status(502).json({ error: "fetch_failed" });
  }
});
