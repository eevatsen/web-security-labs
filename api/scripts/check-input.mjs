// Скрипт перевірки захисту від ін'єкцій, XSS, CSRF і виняткових умов (ЛР №3)
const API_BASE = process.env.API_BASE || "http://localhost:3000";
const DASH_BASE = process.env.DASH_BASE || "http://localhost:3001";
const STATION_KEY = process.env.STATION_KEY || "key-EW-011";

for (const u of [API_BASE, DASH_BASE]) {
  const host = new URL(u).hostname;
  if (!["localhost", "127.0.0.1", "[::1]"].includes(host)) {
    console.error(`[check-input] Дозволено лише локальні адреси, отримано: ${host}`);
    process.exit(1);
  }
}

let failures = 0;
function report(status, label, detail) {
  if (status === "FAIL") failures++;
  console.log(`${status} ${label} — ${detail}`);
}

// 1. Вхід як operator_kyiv (отримання cookie та токена)
const loginRes = await fetch(`${API_BASE}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: "operator_kyiv", password: "kyiv123" }),
});
const setCookies = typeof loginRes.headers.getSetCookie === "function" ? loginRes.headers.getSetCookie() : [];
const accessCookie = setCookies.find(c => c.startsWith("accessToken="))?.split(";")[0] || "";
const bearer = accessCookie.replace(/^accessToken=/, "");
if (!loginRes.ok || !bearer) {
  console.error("Не вдалося увійти як operator_kyiv");
  process.exit(1);
}

// 2. Перевірка SQL-модуля звітності (параметризація і відсутність поля sql)
const repOk = await fetch(`${API_BASE}/api/reports/search?city=${encodeURIComponent("Київ")}`, {
  headers: { authorization: `Bearer ${bearer}` },
});
if (repOk.status === 501) {
  report("SKIP", "SQL /api/reports/search", "Драйвер MongoDB (501)");
} else {
  const repOkBody = await repOk.json().catch(() => ({}));
  report(
    repOk.status === 200 && repOkBody.count === 2 && !("sql" in repOkBody) ? "PASS" : "FAIL",
    "SQL легітимний пошук без поля sql",
    `status=${repOk.status}, count=${repOkBody.count}, hasSql=${"sql" in repOkBody}`,
  );

  // Спеціальний символ одинарної лапки має трактуватися як літеральний текст, без 400/500 і без поля sql
  const repQuote = await fetch(`${API_BASE}/api/reports/search?city=${encodeURIComponent("Київ'тест")}`, {
    headers: { authorization: `Bearer ${bearer}` },
  });
  const repQuoteBody = await repQuote.json().catch(() => ({}));
  report(
    repQuote.status === 200 && repQuoteBody.count === 0 && !("sql" in repQuoteBody) ? "PASS" : "FAIL",
    "SQL параметризація (літеральна лапка)",
    `status=${repQuote.status}, count=${repQuoteBody.count}, hasSql=${"sql" in repQuoteBody}`,
  );

  // Масив параметрів (?city=a&city=b) має відхилятися схемою Zod із 400 invalid_query
  const repArr = await fetch(`${API_BASE}/api/reports/search?city=a&city=b`, {
    headers: { authorization: `Bearer ${bearer}` },
  });
  const repArrBody = await repArr.json().catch(() => ({}));
  report(
    repArr.status === 400 && repArrBody.error === "invalid_query" ? "PASS" : "FAIL",
    "SQL відхилення масиву ?city=a&city=b",
    `status=${repArr.status}, error=${repArrBody.error}`,
  );
}

// 3. Перевірка валідації запитів NoSQL (пошук і вхід)
const sOk = await fetch(`${API_BASE}/api/stations/search?city=${encodeURIComponent("Київ")}`, {
  headers: { authorization: `Bearer ${bearer}` },
});
report(sOk.status === 200 ? "PASS" : "FAIL", "Пошук станцій легітимний рядок", `status=${sOk.status}`);

const sObj = await fetch(`${API_BASE}/api/stations/search?name[$ne]=x`, {
  headers: { authorization: `Bearer ${bearer}` },
});
const sObjBody = await sObj.json().catch(() => ({}));
report(
  sObj.status === 400 && sObjBody.error === "invalid_query" ? "PASS" : "FAIL",
  "Пошук станцій відхилення об'єкта-оператора",
  `status=${sObj.status}, error=${sObjBody.error}`,
);

const lObj = await fetch(`${API_BASE}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: { $ne: "admin" }, password: "x" }),
});
const lObjBody = await lObj.json().catch(() => ({}));
report(
  lObj.status === 400 && lObjBody.error === "invalid_request" ? "PASS" : "FAIL",
  "Вхід відхилення нерядкового username",
  `status=${lObj.status}, error=${lObjBody.error}`,
);

// 4. Перевірка схеми телеметрії та імпорту
const tOk = await fetch(`${API_BASE}/api/stations/EW-011/readings`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-station-key": STATION_KEY },
  body: JSON.stringify({ pm25: 21.5, pm10: 34, no2: 18 }),
});
report(tOk.status === 202 ? "PASS" : "FAIL", "Телеметрія коректні показники", `status=${tOk.status}`);

const tNeg = await fetch(`${API_BASE}/api/stations/EW-011/readings`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-station-key": STATION_KEY },
  body: JSON.stringify({ pm25: -5, pm10: 99999, no2: -1 }),
});
const tNegBody = await tNeg.json().catch(() => ({}));
report(
  tNeg.status === 400 && tNegBody.error === "invalid_reading" ? "PASS" : "FAIL",
  "Телеметрія відхилення позамежних значень",
  `status=${tNeg.status}, error=${tNegBody.error}`,
);

const tExtra = await fetch(`${API_BASE}/api/stations/EW-011/readings`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-station-key": STATION_KEY },
  body: JSON.stringify({ pm25: 12, pm10: 20, no2: 10, extra: "x" }),
});
const tExtraBody = await tExtra.json().catch(() => ({}));
report(
  tExtra.status === 400 && tExtraBody.error === "invalid_reading" ? "PASS" : "FAIL",
  "Телеметрія відхилення зайвого поля",
  `status=${tExtra.status}, error=${tExtraBody.error}`,
);

const impOk = await fetch(`${API_BASE}/api/stations/EW-011/import`, {
  method: "POST",
  headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` },
  body: JSON.stringify({ sourceUrl: "http://127.0.0.1:4100/readings.json" }),
});
const impOkBody = await impOk.json().catch(() => ({}));
report(
  impOk.status === 200 && impOkBody.imported === 3 && impOkBody.skipped === 0 ? "PASS" : "FAIL",
  "Імпорт із валідацією рядків (imported/skipped)",
  `status=${impOk.status}, body=${JSON.stringify(impOkBody)}`,
);

// 5. Перевірка захисту від CSRF (Fetch Metadata + HMAC X-CSRF-Token)
const csrfMissing = await fetch(`${API_BASE}/api/stations/EW-017/note`, {
  method: "PUT",
  headers: { "content-type": "application/json", cookie: accessCookie },
  body: JSON.stringify({ note: "" }),
});
const csrfMissingBody = await csrfMissing.json().catch(() => ({}));
report(
  csrfMissing.status === 403 && csrfMissingBody.error === "csrf_rejected" ? "PASS" : "FAIL",
  "CSRF відхилення PUT із cookie без X-CSRF-Token",
  `status=${csrfMissing.status}, error=${csrfMissingBody.error}`,
);

const csrfSite = await fetch(`${API_BASE}/auth/logout`, {
  method: "POST",
  headers: { cookie: accessCookie, "sec-fetch-site": "same-site" },
});
const csrfSiteBody = await csrfSite.json().catch(() => ({}));
report(
  csrfSite.status === 403 && csrfSiteBody.error === "csrf_rejected" ? "PASS" : "FAIL",
  "CSRF відхилення Sec-Fetch-Site: same-site",
  `status=${csrfSite.status}, error=${csrfSiteBody.error}`,
);

const csrfGet = await fetch(`${API_BASE}/auth/csrf`, { headers: { cookie: accessCookie } });
const csrfGetBody = await csrfGet.json().catch(() => ({}));
const csrfToken = csrfGetBody.csrfToken || "";
const csrfValid = csrfToken
  ? await fetch(`${API_BASE}/api/stations/EW-017/note`, {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        cookie: accessCookie,
        "x-csrf-token": csrfToken,
      },
      body: JSON.stringify({ note: "" }),
    })
  : { status: 0 };
report(
  csrfGet.status === 200 && csrfValid.status === 200 ? "PASS" : "FAIL",
  "CSRF легітимне збереження через GET /auth/csrf",
  `get=${csrfGet.status}, put=${csrfValid.status}`,
);

// 6. Перевірка виняткових умов (400 bad_request, 415, 400 invalid_note, 404 not_found)
const badJson = await fetch(`${API_BASE}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: "{bad json",
});
const badJsonText = await badJson.text();
let badJsonParsed = null;
try { badJsonParsed = JSON.parse(badJsonText); } catch {}
report(
  badJson.status === 400 && badJsonParsed?.error === "bad_request" && !badJsonText.includes("at ") ? "PASS" : "FAIL",
  "Зіпсований JSON -> 400 bad_request без stack trace",
  `status=${badJson.status}, body=${badJsonText.slice(0, 80)}`,
);

const badCt = await fetch(`${API_BASE}/api/stations/EW-017/note`, {
  method: "PUT",
  headers: { "content-type": "text/plain", authorization: `Bearer ${bearer}` },
  body: "plain text",
});
const badCtBody = await badCt.json().catch(() => ({}));
report(
  badCt.status === 415 && badCtBody.error === "unsupported_media_type" ? "PASS" : "FAIL",
  "Непідтримуваний Content-Type text/plain -> 415",
  `status=${badCt.status}, error=${badCtBody.error}`,
);

const noNote = await fetch(`${API_BASE}/api/stations/EW-017/note`, {
  method: "PUT",
  headers: { "content-type": "application/json", authorization: `Bearer ${bearer}` },
  body: JSON.stringify({}),
});
const noNoteBody = await noNote.json().catch(() => ({}));
report(
  noNote.status === 400 && noNoteBody.error === "invalid_note" ? "PASS" : "FAIL",
  "PUT /note без поля note -> 400 invalid_note",
  `status=${noNote.status}, error=${noNoteBody.error}`,
);

const notFound = await fetch(`${API_BASE}/api/no-such-route`);
const nfBody = await notFound.json().catch(() => ({}));
report(
  notFound.status === 404 && nfBody.error === "not_found" ? "PASS" : "FAIL",
  "Невідомий маршрут -> JSON 404 not_found",
  `status=${notFound.status}, body=${JSON.stringify(nfBody)}`,
);

console.log(`Невідповідностей: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
