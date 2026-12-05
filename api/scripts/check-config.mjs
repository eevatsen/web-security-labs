// Скрипт перевірки загартування конфігурації API, TLS, дашборда й гігієни репозиторію (ЛР №4)
import https from "node:https";
import tls from "node:tls";
import net from "node:net";
import os from "node:os";
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";

const API_HTTP = process.env.API_BASE || "http://127.0.0.1:3000";
const API_HTTPS = process.env.API_HTTPS || "https://127.0.0.1:3443";
const DASH_BASE = process.env.DASH_BASE || "http://127.0.0.1:3001";

for (const u of [API_HTTP, API_HTTPS, DASH_BASE]) {
  const host = new URL(u).hostname;
  if (!["localhost", "127.0.0.1", "[::1]"].includes(host)) {
    console.error(`[check-config] Дозволено лише локальні адреси, отримано: ${host}`);
    process.exit(1);
  }
}

let failures = 0;
function report(status, title, actual = "") {
  if (status === "FAIL") failures++;
  console.log(`${status} ${title}${actual ? ` (${actual})` : ""}`);
}

// 1. Вхід як operator_kyiv
const loginRes = await fetch(`${API_HTTP}/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: "operator_kyiv", password: "kyiv123" }),
});
const setCookies = typeof loginRes.headers.getSetCookie === "function" ? loginRes.headers.getSetCookie() : [];
const accessCookie = setCookies.find(c => c.startsWith("accessToken="))?.split(";")[0] || "";
const token = accessCookie.replace(/^accessToken=/, "") || (await loginRes.json().catch(() => ({})))?.accessToken || "";
if (!loginRes.ok || !token) {
  console.error("[check-config] Не вдалося увійти як operator_kyiv");
  process.exit(1);
}

function checkApiHeaders(prefix, headers) {
  const xpb = headers.get("x-powered-by");
  report(!xpb ? "PASS" : "FAIL", `${prefix}: X-Powered-By відсутній`, xpb ? `є: ${xpb}` : "ok");

  const xcto = (headers.get("x-content-type-options") || "").toLowerCase();
  report(xcto === "nosniff" ? "PASS" : "FAIL", `${prefix}: X-Content-Type-Options nosniff`, xcto || "немає");

  const xfo = (headers.get("x-frame-options") || "").toUpperCase();
  report(xfo === "DENY" ? "PASS" : "FAIL", `${prefix}: X-Frame-Options DENY`, xfo || "немає");

  const cc = (headers.get("cache-control") || "").toLowerCase();
  report(cc.includes("no-store") ? "PASS" : "FAIL", `${prefix}: Cache-Control no-store`, cc || "немає");

  const csp = headers.get("content-security-policy") || "";
  report(
    csp.includes("default-src 'none'") && csp.includes("frame-ancestors 'none'") ? "PASS" : "FAIL",
    `${prefix}: CSP default-src 'none' і frame-ancestors 'none'`,
    csp || "немає",
  );

  const ct = (headers.get("content-type") || "").toLowerCase();
  report(ct.startsWith("application/json") ? "PASS" : "FAIL", `${prefix}: Content-Type application/json`, ct || "немає");
}

// 2. HTTP API checks: /health, /api/stations, /no-such-route
for (const ep of [
  { p: "/health", h: {} },
  { p: "/api/stations", h: { authorization: `Bearer ${token}` } },
  { p: "/no-such-route", h: {} },
]) {
  const r = await fetch(`${API_HTTP}${ep.p}`, { headers: ep.h });
  checkApiHeaders(`API ${ep.p}`, r.headers);
}

// 3. HTTPS API check (https://127.0.0.1:3443/health) із перевіркою сертифіката через ca
const certUrl = new URL("../certs/dev-cert.pem", import.meta.url);
if (!existsSync(certUrl)) {
  report("FAIL", "HTTPS 127.0.0.1:3443: файл certs/dev-cert.pem", "не знайдено");
} else {
  const ca = readFileSync(certUrl);
  await new Promise((resolve) => {
    const req = https.request(
      `${API_HTTPS}/health`,
      { method: "GET", ca, rejectUnauthorized: true, timeout: 3000 },
      (res) => {
        const proto = res.socket.getProtocol();
        report(
          proto === "TLSv1.2" || proto === "TLSv1.3" ? "PASS" : "FAIL",
          "HTTPS 127.0.0.1:3443: версія TLS 1.2/1.3",
          proto || "невідомо",
        );
        const hdrs = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v !== undefined) hdrs.set(k, Array.isArray(v) ? v.join(", ") : String(v));
        }
        const hsts = hdrs.get("strict-transport-security") || "";
        const m = /max-age=(\d+)/i.exec(hsts);
        report(
          m && Number(m[1]) >= 31536000 ? "PASS" : "FAIL",
          "HTTPS 127.0.0.1:3443: HSTS max-age>=31536000",
          hsts || "немає",
        );
        checkApiHeaders("HTTPS /health", hdrs);
        res.resume();
        res.on("end", resolve);
      },
    );
    req.on("error", (err) => {
      report("FAIL", "HTTPS 127.0.0.1:3443: з'єднання", err.code || err.message);
      resolve();
    });
    req.end();
  });

  // 4. Перевірка відхилення TLS 1.2 із суто CBC-наборами шифрів
  await new Promise((resolve) => {
    const sock = tls.connect(
      {
        host: "127.0.0.1",
        port: Number(new URL(API_HTTPS).port) || 3443,
        ca,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.2",
        ciphers: "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384",
        timeout: 3000,
      },
      () => {
        const c = sock.getCipher();
        report("FAIL", "HTTPS TLS 1.2 CBC-only відхилено", `прийнято: ${c?.name}`);
        sock.end();
        resolve();
      },
    );
    sock.on("error", (err) => {
      report("PASS", "HTTPS TLS 1.2 CBC-only відхилено", err.code || err.message.slice(0, 60));
      resolve();
    });
  });
}

// 5. Перевірка дашборда (/, /stations)
for (const dp of [
  { p: "/", h: {} },
  { p: "/stations", h: { cookie: `accessToken=${token}` } },
]) {
  try {
    const r = await fetch(`${DASH_BASE}${dp.p}`, { headers: dp.h, redirect: "manual" });
    const h = r.headers;
    const xpb = h.get("x-powered-by");
    report(!xpb ? "PASS" : "FAIL", `Дашборд ${dp.p}: X-Powered-By відсутній`, xpb || "ok");
    const xcto = (h.get("x-content-type-options") || "").toLowerCase();
    report(xcto === "nosniff" ? "PASS" : "FAIL", `Дашборд ${dp.p}: X-Content-Type-Options nosniff`, xcto || "немає");
    const rp = h.get("referrer-policy") || "";
    report(Boolean(rp) ? "PASS" : "FAIL", `Дашборд ${dp.p}: Referrer-Policy`, rp || "немає");
    const pp = h.get("permissions-policy") || "";
    report(Boolean(pp) ? "PASS" : "FAIL", `Дашборд ${dp.p}: Permissions-Policy`, pp || "немає");
    const csp = h.get("content-security-policy") || "";
    const cspOk =
      csp.includes("object-src 'none'") &&
      csp.includes("base-uri") &&
      csp.includes("frame-ancestors 'none'") &&
      !csp.includes("'unsafe-eval'");
    report(cspOk ? "PASS" : "FAIL", `Дашборд ${dp.p}: Content-Security-Policy`, csp ? csp.slice(0, 80) : "немає");
  } catch (e) {
    report("FAIL", `Дашборд ${dp.p}: з'єднання`, e.message);
  }
}

// 6. Перевірка зовнішніх IPv4-інтерфейсів на недоступність портів 3000, 3001, 3443
const extIps = [];
for (const ifaces of Object.values(os.networkInterfaces())) {
  for (const addr of ifaces || []) {
    if (addr.family === "IPv4" && !addr.internal) extIps.push(addr.address);
  }
}
if (extIps.length === 0) {
  report("SKIP", "Мережа: зовнішні IPv4-інтерфейси відсутні");
} else {
  for (const ip of extIps) {
    for (const port of [3000, 3001, 3443]) {
      const open = await new Promise((resolve) => {
        const s = net.createConnection({ host: ip, port, timeout: 1000 });
        s.once("connect", () => { s.destroy(); resolve(true); });
        s.once("timeout", () => { s.destroy(); resolve(false); });
        s.once("error", () => { s.destroy(); resolve(false); });
      });
      report(!open ? "PASS" : "FAIL", `Мережа ${ip}:${port}: порт недоступний ззовні`, open ? "з'єднання встановлено" : "відхилено");
    }
  }
}

// 7. Перевірка відстежуваних файлів репозиторію (git ls-files)
try {
  const gitBin = existsSync("C:\\Users\\vanya\\tools\\mingit\\cmd\\git.exe")
    ? "C:\\Users\\vanya\\tools\\mingit\\cmd\\git.exe"
    : "git";
  const tracked = execFileSync(gitBin, ["ls-files"], {
    cwd: new URL("../..", import.meta.url),
    encoding: "utf8",
  }).split(/\r?\n/).filter(Boolean);

  const badEnv = tracked.filter(f => /(^|\/)\.env(\..+)?$/.test(f) && !f.endsWith(".env.example"));
  const badKeys = tracked.filter(f => /\.(pem|key)$/i.test(f));
  const badLogs = tracked.filter(f => f.startsWith("api/logs/"));

  report(badEnv.length === 0 ? "PASS" : "FAIL", "Репозиторій: .env не відстежується", badEnv.join(", ") || "ok");
  report(badKeys.length === 0 ? "PASS" : "FAIL", "Репозиторій: *.pem/*.key не відстежуються", badKeys.join(", ") || "ok");
  report(badLogs.length === 0 ? "PASS" : "FAIL", "Репозиторій: api/logs/ не відстежується", badLogs.join(", ") || "ok");
} catch (e) {
  report("FAIL", "Репозиторій: git ls-files", e.message);
}

console.log(`Невідповідностей: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
