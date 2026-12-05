// Аналізатор журналу подій безпеки logs/security.jsonl -> logs/alerts.jsonl (ЛР №4)
import { existsSync, statSync, openSync, readSync, closeSync, appendFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const API_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LOG_FILE = resolve(API_ROOT, process.env.SECURITY_LOG || "./logs/security.jsonl");
const ALERTS_FILE = resolve(API_ROOT, "./logs/alerts.jsonl");
const FROM_START = process.argv.includes("--from-start");

mkdirSync(dirname(ALERTS_FILE), { recursive: true });

// Усі правила алертингу в єдиному об'єкті конфігурації
const RULES = {
  brute_force_user: {
    level: "HIGH",
    windowMs: 60 * 1000,
    threshold: 5,
    match: (ev) =>
      (ev.event.startsWith("authn_login_fail:") && !ev.event.startsWith("authn_login_fail:station/")) ||
      (ev.event.startsWith("excess_rate_limit_exceeded:") && !ev.event.startsWith("excess_rate_limit_exceeded:station/") && ev.event !== "excess_rate_limit_exceeded:mfa"),
    key: (ev) => ev.event.split(":")[1] || "unknown",
    playbook: "Перевірити джерело запитів, переконатися у спрацюванні rate limiting і за потреби тимчасово заблокувати IP або попередити власника акаунта.",
  },
  token_reuse: {
    level: "CRITICAL",
    windowMs: 60 * 1000,
    threshold: 1,
    match: (ev) => ev.event.startsWith("authn_token_reuse"),
    key: (ev) => ev.event.split(":")[1] || "unknown",
    playbook: "Негайно підтвердити відкликання всієї сім'ї refresh-токенів, ініціювати скидання пароля користувача та провести розслідування компрометації сесії.",
  },
  object_enumeration: {
    level: "HIGH",
    windowMs: 60 * 1000,
    threshold: 10,
    match: (ev) => ev.event.startsWith("authz_fail:"),
    key: (ev) => ev.event.split(":")[1] || "unknown",
    playbook: "Перевірити активність облікового запису на перебір ідентифікаторів станцій і за необхідності тимчасово відкликати сесію.",
  },
  ssrf_attempt: {
    level: "HIGH",
    windowMs: 60 * 1000,
    threshold: 1,
    match: (ev) => ev.event.startsWith("malicious_ssrf:"),
    key: (ev) => ev.event.split(":")[1] || "unknown",
    playbook: "Перевірити користувача та цільовий вузол імпорту, упевнитися у відсутності виходу запиту за межі allowlist.",
  },
  station_anomaly: {
    level: "MEDIUM",
    windowMs: 60 * 1000,
    threshold: 5,
    match: (ev) =>
      ev.event.startsWith("authn_login_fail:station/") ||
      ev.event.startsWith("input_validation_fail:station/") ||
      ev.event.startsWith("excess_rate_limit_exceeded:station/"),
    key: (ev) => {
      const m = /station\/([^:]+)/.exec(ev.event);
      return m ? m[1] : "unknown";
    },
    playbook: "Перевірити станцію моніторингу на збій прошивки або компрометацію ключа; за потреби перевипустити secretHash станції.",
  },
  attack_tool: {
    level: "LOW",
    windowMs: 10 * 60 * 1000,
    threshold: 1,
    match: (ev) => /sqlmap|nikto/i.test(String(ev.useragent || "")),
    key: (ev) => ev.source_ip || "unknown",
    playbook: "Зафіксувати джерело автоматизованого сканування; перевірити, чи входить адреса до погодженого обсягу тестування.",
  },
};

const buckets = new Map();       // `${ruleName}|${key}` -> Array<{ ts, reqId }>
const lastAlerted = new Map();   // `${ruleName}|${key}` -> timestamp ms

function processEvent(ev) {
  const ts = Date.parse(ev.datetime) || Date.now();
  for (const [ruleName, rule] of Object.entries(RULES)) {
    if (!rule.match(ev)) continue;
    const key = rule.key(ev);
    const id = `${ruleName}|${key}`;
    const list = (buckets.get(id) || []).filter(item => ts - item.ts <= rule.windowMs);
    list.push({ ts, reqId: ev.request_id || "" });
    buckets.set(id, list);

    if (list.length >= rule.threshold) {
      const prev = lastAlerted.get(id) || 0;
      if (ts - prev >= rule.windowMs) {
        lastAlerted.set(id, ts);
        const alert = {
          datetime: new Date().toISOString(),
          rule: ruleName,
          level: rule.level,
          key,
          count: list.length,
          first_event: new Date(list[0].ts).toISOString(),
          last_event: new Date(list[list.length - 1].ts).toISOString(),
          request_ids: list.slice(-5).map(i => i.reqId).filter(Boolean),
          playbook: rule.playbook,
        };
        appendFileSync(ALERTS_FILE, JSON.stringify(alert) + "\n", "utf8");
        console.log(`[ALERT][${alert.level}] ${alert.rule} key=${alert.key} count=${alert.count}`);
      }
    }
  }
}

let offset = 0;
let partial = "";

if (!FROM_START && existsSync(LOG_FILE)) {
  offset = statSync(LOG_FILE).size;
}

function poll() {
  if (!existsSync(LOG_FILE)) return;
  const size = statSync(LOG_FILE).size;
  if (size < offset) {
    offset = 0;
    partial = "";
  }
  if (size === offset) return;

  const len = size - offset;
  const buf = Buffer.alloc(len);
  const fd = openSync(LOG_FILE, "r");
  try {
    readSync(fd, buf, 0, len, offset);
  } finally {
    closeSync(fd);
  }
  offset = size;

  const chunk = partial + buf.toString("utf8");
  const lines = chunk.split("\n");
  partial = lines.pop() ?? "";

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      processEvent(JSON.parse(trimmed));
    } catch {
      // ігноруємо пошкоджені рядки
    }
  }
}

console.log(`[alert-watch] Спостереження за ${LOG_FILE} (fromStart=${FROM_START})`);
poll();
setInterval(poll, 500);
