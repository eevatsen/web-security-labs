// Скрипт перевірки відповідності API політиці docs/ACCESS-MATRIX.md (ЛР №2)
const BASE = process.env.API_BASE || "http://localhost:3000";

const parsed = new URL(BASE);
if (!["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname)) {
  console.error(`[check-access] Дозволено лише локальні адреси (localhost/127.0.0.1/[::1]), отримано: ${parsed.hostname}`);
  process.exit(1);
}

const USERS = {
  admin:         { username: "admin",         password: "Admin!2026" },
  operator_kyiv: { username: "operator_kyiv", password: "kyiv123" },
  viewer:        { username: "viewer",        password: "viewer000" },
  auditor:       { username: "auditor",       password: "audit321" },
};

const EXPECTED_STATIONS = {
  admin:         ["EW-011", "EW-012", "EW-017", "EW-031", "EW-042"],
  operator_kyiv: ["EW-011", "EW-012", "EW-017"],
  viewer:        ["EW-011", "EW-012", "EW-017"],
};

const tokens = {};
let failures = 0;

function extractToken(res, body) {
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  for (const c of cookies) {
    const m = /^accessToken=([^;]+)/.exec(c);
    if (m) return m[1];
  }
  return body?.accessToken || null;
}

async function loginAll() {
  for (const [key, creds] of Object.entries(USERS)) {
    const res = await fetch(`${BASE}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(creds),
    });
    const body = await res.json().catch(() => ({}));
    const tok = extractToken(res, body);
    if (!res.ok || !tok) {
      console.log(`FAIL ${key} POST /auth/login → ${res.status} (очікувано 200 із токеном)`);
      failures++;
    } else {
      tokens[key] = tok;
    }
  }
}

function report(ok, user, method, path, actual, expected) {
  const tag = ok ? "PASS" : "FAIL";
  if (!ok) failures++;
  console.log(`${tag} ${user} ${method} ${path} → ${actual} (очікувано ${expected})`);
}

async function req(user, method, path, body = undefined) {
  const headers = {};
  if (tokens[user]) headers["authorization"] = `Bearer ${tokens[user]}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => null);
  return { status: res.status, data };
}

const CHECKS = [
  // operator_kyiv (свої: EW-011, EW-012, EW-017; чужі: EW-031, EW-042)
  { u: "operator_kyiv", m: "GET",   p: "/api/stations/EW-011",              exp: [200] },
  { u: "operator_kyiv", m: "GET",   p: "/api/stations/EW-042",              exp: [403, 404] },
  { u: "operator_kyiv", m: "GET",   p: "/api/stations/EW-011/measurements", exp: [200] },
  { u: "operator_kyiv", m: "GET",   p: "/api/stations/EW-042/measurements", exp: [403, 404] },
  { u: "operator_kyiv", m: "PATCH", p: "/api/stations/EW-011/threshold",    exp: [403], body: { pm25AlertThreshold: 35 } },
  { u: "operator_kyiv", m: "PATCH", p: "/api/stations/EW-042/threshold",    exp: [403], body: { pm25AlertThreshold: 45 } },
  { u: "operator_kyiv", m: "PUT",   p: "/api/stations/EW-017/note",         exp: [200], body: { note: "" } },
  { u: "operator_kyiv", m: "PUT",   p: "/api/stations/EW-042/note",         exp: [403, 404], body: { note: "" } },
  { u: "operator_kyiv", m: "POST",  p: "/api/stations/EW-011/import",       exp: [200], body: { sourceUrl: "http://127.0.0.1:4100/readings.json" } },
  { u: "operator_kyiv", m: "POST",  p: "/api/stations/EW-042/import",       exp: [403, 404], body: { sourceUrl: "http://127.0.0.1:4100/readings.json" } },
  { u: "operator_kyiv", m: "GET",   p: "/api/admin/stations",               exp: [403] },

  // viewer (місто Київ: EW-011, EW-012, EW-017; чуже місто: EW-042)
  { u: "viewer", m: "GET",   p: "/api/stations/EW-011",              exp: [200] },
  { u: "viewer", m: "GET",   p: "/api/stations/EW-042",              exp: [403, 404] },
  { u: "viewer", m: "GET",   p: "/api/stations/EW-011/measurements", exp: [200] },
  { u: "viewer", m: "GET",   p: "/api/stations/EW-042/measurements", exp: [403, 404] },
  { u: "viewer", m: "PATCH", p: "/api/stations/EW-011/threshold",    exp: [403], body: { pm25AlertThreshold: 35 } },
  { u: "viewer", m: "PUT",   p: "/api/stations/EW-017/note",         exp: [403], body: { note: "" } },
  { u: "viewer", m: "POST",  p: "/api/stations/EW-011/import",       exp: [403], body: { sourceUrl: "http://127.0.0.1:4100/readings.json" } },
  { u: "viewer", m: "GET",   p: "/api/admin/stations",               exp: [403] },

  // auditor (роль поза таблицею -> 403 для рядків 1-7 і 9)
  { u: "auditor", m: "GET",   p: "/api/stations",                     exp: [403] },
  { u: "auditor", m: "GET",   p: "/api/stations/EW-011",              exp: [403] },
  { u: "auditor", m: "GET",   p: "/api/stations/EW-011/measurements", exp: [403] },
  { u: "auditor", m: "PATCH", p: "/api/stations/EW-011/threshold",    exp: [403], body: { pm25AlertThreshold: 35 } },
  { u: "auditor", m: "PUT",   p: "/api/stations/EW-017/note",         exp: [403], body: { note: "" } },
  { u: "auditor", m: "POST",  p: "/api/stations/EW-011/import",       exp: [403], body: { sourceUrl: "http://127.0.0.1:4100/readings.json" } },
  { u: "auditor", m: "GET",   p: "/api/admin/stations",               exp: [403] },

  // admin (рядки 1-6 і 9 + перевірка некоректного порогу)
  { u: "admin", m: "GET",   p: "/api/stations/EW-042",              exp: [200] },
  { u: "admin", m: "GET",   p: "/api/stations/EW-042/measurements", exp: [200] },
  { u: "admin", m: "PATCH", p: "/api/stations/EW-042/threshold",    exp: [200], body: { pm25AlertThreshold: 45 } },
  { u: "admin", m: "PATCH", p: "/api/stations/EW-042/threshold",    exp: [400], body: { pm25AlertThreshold: -5 } },
  { u: "admin", m: "PUT",   p: "/api/stations/EW-042/note",         exp: [200], body: { note: "" } },
  { u: "admin", m: "GET",   p: "/api/admin/stations",               exp: [200] },
];

async function checkListsAndSearch() {
  for (const [user, allowed] of Object.entries(EXPECTED_STATIONS)) {
    const rList = await req(user, "GET", "/api/stations");
    const ids = Array.isArray(rList.data?.stations)
      ? rList.data.stations.map(s => s.stationId).sort()
      : [];
    const exact = rList.status === 200 && JSON.stringify(ids) === JSON.stringify([...allowed].sort());
    report(exact, user, "GET", "/api/stations [list]", `${rList.status} [${ids.join(",")}]`, `200 [${allowed.join(",")}]`);

    const searchPath = `/api/stations/search?city=${encodeURIComponent("Одеса")}`;
    const rSearch = await req(user, "GET", searchPath);
    const sIds = Array.isArray(rSearch.data?.stations)
      ? rSearch.data.stations.map(s => s.stationId)
      : [];
    const subset = rSearch.status === 200 && sIds.every(id => allowed.includes(id));
    report(subset, user, "GET", "/api/stations/search?city=Одеса [subset]", `${rSearch.status} [${sIds.join(",")}]`, `200 ⊆ [${allowed.join(",")}]`);
  }
}

await loginAll();
for (const c of CHECKS) {
  const r = await req(c.u, c.m, c.p, c.body);
  report(c.exp.includes(r.status), c.u, c.m, c.p, r.status, c.exp.join("/"));
}
await checkListsAndSearch();

console.log(`Невідповідностей: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
