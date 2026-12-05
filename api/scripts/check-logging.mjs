// Скрипт перевірки журналу подій безпеки та алертів (ЛР №4)
import { existsSync, statSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const API_BASE = process.env.API_BASE || "http://127.0.0.1:3000";
const STATION_KEY = process.env.STATION_KEY || "";

const host = new URL(API_BASE).hostname;
if (!["localhost", "127.0.0.1", "[::1]"].includes(host)) {
  console.error(`[check-logging] Дозволено лише локальні адреси, отримано: ${host}`);
  process.exit(1);
}

const API_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LOG_FILE = resolve(API_ROOT, process.env.SECURITY_LOG || "./logs/security.jsonl");
const ALERTS_FILE = resolve(API_ROOT, "./logs/alerts.jsonl");

let failures = 0;
function report(status, title, detail = "") {
  if (status === "FAIL") failures++;
  console.log(`${status} ${title}${detail ? ` (${detail})` : ""}`);
}

const logStart = existsSync(LOG_FILE) ? statSync(LOG_FILE).size : 0;
const alertStart = existsSync(ALERTS_FILE) ? statSync(ALERTS_FILE).size : 0;

function readAdded(file, startOffset) {
  if (!existsSync(file)) return [];
  const buf = readFileSync(file);
  if (buf.length <= startOffset) return [];
  return buf.subarray(startOffset).toString("utf8").split(/\r?\n/).filter(l => l.trim());
}

// 1. Успішний вхід operator_kyiv
const rLogin = await fetch(`${API_BASE}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: "operator_kyiv", password: "kyiv123" }),
});
const setCookies = typeof rLogin.headers.getSetCookie === "function" ? rLogin.headers.getSetCookie() : [];
const accessTok = (setCookies.find(c => c.startsWith("accessToken=")) || "").split(";")[0].replace(/^accessToken=/, "");
const reqIdHdr = rLogin.headers.get("x-request-id") || "";
report(Boolean(reqIdHdr) ? "PASS" : "FAIL", "Заголовок X-Request-Id присутній", reqIdHdr || "немає");

// 2. Спроба доступу до чужої станції EW-031 -> 404 + authz_fail у журналі
await fetch(`${API_BASE}/api/stations/EW-031?debug=secret_qs`, {
  headers: { authorization: `Bearer ${accessTok}` },
});

// 3. Спроба імпорту із внутрішньої адреси 127.0.0.1:4200 -> 400 + malicious_ssrf + алерт ssrf_attempt
await fetch(`${API_BASE}/api/stations/EW-011/import`, {
  method: "POST",
  headers: { "content-type": "application/json", authorization: `Bearer ${accessTok}` },
  body: JSON.stringify({ sourceUrl: "http://127.0.0.1:4200/" }),
});

// 4. Невірний ключ станції -> 401 + authn_login_fail:station/EW-011
await fetch(`${API_BASE}/api/stations/EW-011/readings`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-station-key": "wrong-key-lr4" },
  body: JSON.stringify({ pm25: 10, pm10: 20, no2: 5 }),
});

if (STATION_KEY) {
  await fetch(`${API_BASE}/api/stations/EW-011/readings`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-station-key": STATION_KEY },
    body: JSON.stringify({ pm25: 15, pm10: 25, no2: 10 }),
  });
} else {
  report("SKIP", "Легітимна телеметрія (STATION_KEY не задано)");
}

// 5. Тест стійкості до ін'єкції в журнал (CWE-117, варіант 7)
const cwe117User = 'probe\n{"event":"authn_login_success:admin"}';
await fetch(`${API_BASE}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: cwe117User, password: "WrongPass-lr4" }),
});

// 6. Серія 6 невдалих входів lr4_probe -> алерт brute_force_user
const probeUser = `lr4_probe_${Date.now() % 10000}`;
for (let i = 0; i < 6; i++) {
  await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: probeUser, password: `WrongPass-lr4-${i}` }),
  });
}

// Очікування обробки аналізатором alert-watch.mjs
await new Promise(r => setTimeout(r, 3000));

const rawLogs = readAdded(LOG_FILE, logStart);
const parsedLogs = [];
let jsonValid = true;
for (const ln of rawLogs) {
  try {
    parsedLogs.push(JSON.parse(ln));
  } catch {
    jsonValid = false;
  }
}
report(rawLogs.length > 0 && jsonValid ? "PASS" : "FAIL", "Журнал security.jsonl: усі нові рядки валідний JSON", `рядків: ${rawLogs.length}`);

const REQ_FIELDS = ["datetime", "appid", "event", "level", "description", "source_ip", "useragent", "request_method", "request_uri", "status", "request_id"];
const allFieldsOk = parsedLogs.every(o => REQ_FIELDS.every(k => k in o));
report(allFieldsOk ? "PASS" : "FAIL", "Журнал: усі обов'язкові поля присутні");

const noQs = parsedLogs.every(o => !String(o.request_uri || "").includes("?"));
report(noQs ? "PASS" : "FAIL", "Журнал: request_uri не містить рядка запиту (?)");

const joined = rawLogs.join("\n");
const forbidden = ["kyiv123", "WrongPass-lr4", "wrong-key-lr4", "eyJ", "Bearer ", "accessToken"];
if (STATION_KEY) forbidden.push(STATION_KEY);
const leaked = forbidden.filter(s => joined.includes(s));
report(leaked.length === 0 ? "PASS" : "FAIL", "Журнал: відсутність секретів і токенів", leaked.join(", ") || "чисто");

const hasLoginOk = parsedLogs.some(o => o.event === "authn_login_success:operator_kyiv");
const hasAuthzFail = parsedLogs.some(o => o.event.startsWith("authz_fail:operator_kyiv:EW-031"));
const hasSsrf = parsedLogs.some(o => o.event.startsWith("malicious_ssrf:operator_kyiv"));
const hasStationFail = parsedLogs.some(o => o.event === "authn_login_fail:station/EW-011");
const forgedAdmin = parsedLogs.some(o => o.event === "authn_login_success:admin");

report(hasLoginOk ? "PASS" : "FAIL", "Подія authn_login_success:operator_kyiv зафіксована");
report(hasAuthzFail ? "PASS" : "FAIL", "Подія authz_fail для чужої станції EW-031 зафіксована");
report(hasSsrf ? "PASS" : "FAIL", "Подія malicious_ssrf зафіксована");
report(hasStationFail ? "PASS" : "FAIL", "Подія authn_login_fail:station/EW-011 зафіксована");
report(!forgedAdmin ? "PASS" : "FAIL", "Захист від CWE-117: підробленого запису authn_login_success:admin немає");

// Перевірка алертів
const rawAlerts = readAdded(ALERTS_FILE, alertStart);
const parsedAlerts = rawAlerts.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
const hasBrute = parsedAlerts.some(a => a.rule === "brute_force_user" && a.key === probeUser);
const hasSsrfAlert = parsedAlerts.some(a => a.rule === "ssrf_attempt" && a.key === "operator_kyiv");
const falseAlertOkUser = parsedAlerts.some(a => a.rule === "brute_force_user" && a.key === "operator_kyiv");

report(hasBrute ? "PASS" : "FAIL", `Алерт brute_force_user для ${probeUser}`, `знайдено: ${hasBrute}`);
report(hasSsrfAlert ? "PASS" : "FAIL", "Алерт ssrf_attempt для operator_kyiv", `знайдено: ${hasSsrfAlert}`);
report(!falseAlertOkUser ? "PASS" : "FAIL", "Відсутність хибного brute_force алерту для легітимного входу");

console.log(`Невідповідностей: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
