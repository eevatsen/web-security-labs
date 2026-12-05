import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "./app.js";
import { connectDB } from "./lib/db.js";
import { config } from "./config.js";
import { User } from "./models/index.js";
import { seedDatabase } from "./lib/seedData.js";
import { logSecurityEvent } from "./security/audit.js";

const API_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Набори шифрів TLS 1.2 (Mozilla SSL Configuration Generator — профіль Intermediate, лише ECDHE + AEAD)
export const TLS12_AEAD_CIPHERS = [
  "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-CHACHA20-POLY1305",
].join(":");

await connectDB();

if ((await User.countDocuments({})) === 0) {
  const n = await seedDatabase();
  console.log(`[seed] порожню базу наповнено: користувачів ${n.users}, станцій ${n.stations}`);
}

const app = createApp();
const host = process.env.HOST || "127.0.0.1";
const httpPort = config.port;
const httpsPort = process.env.HTTPS_PORT ? Number(process.env.HTTPS_PORT) : 0;

let tlsOptions = null;
if (httpsPort) {
  const certPath = resolve(API_ROOT, process.env.TLS_CERT_FILE || "./certs/dev-cert.pem");
  const keyPath = resolve(API_ROOT, process.env.TLS_KEY_FILE || "./certs/dev-key.pem");
  try {
    tlsOptions = {
      cert: readFileSync(certPath),
      key: readFileSync(keyPath),
      minVersion: "TLSv1.2",
      ciphers: TLS12_AEAD_CIPHERS,
      honorCipherOrder: true,
    };
  } catch (e) {
    console.error(`[tls] FATAL: не вдалося прочитати файли TLS (${certPath}, ${keyPath}): ${e.code || e.message}`);
    process.exit(1);
  }
}

http.createServer(app).listen(httpPort, host, () => {
  console.log(`[api] HTTP  http://${host}:${httpPort}  (DB_DRIVER=${process.env.DB_DRIVER || "mongo"})`);
});

if (tlsOptions) {
  https.createServer(tlsOptions, app).listen(httpsPort, host, () => {
    console.log(`[api] HTTPS https://${host}:${httpsPort} (TLS 1.2+/1.3 AEAD)`);
  });
}

logSecurityEvent(null, {
  event: `sys_startup:${host}:${httpPort}${httpsPort ? `,https:${httpsPort}` : ""}`,
  level: "INFO",
  description: "Запуск сервера API ЕкоМоніторинг",
  status: 0,
});
