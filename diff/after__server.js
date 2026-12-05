const https = require("node:https");
const fs = require("node:fs");
const next = require("next");

if (!process.env.JWT_SECRET) {
  console.error("FATAL: JWT_SECRET is not configured");
  process.exit(1);
}

const app = next({ dev: false });
const handle = app.getRequestHandler();

app.prepare().then(() => {
  https
    .createServer(
      {
        key: fs.readFileSync("dev-key.pem"),
        cert: fs.readFileSync("dev-cert.pem"),
        minVersion: "TLSv1.2",
        honorCipherOrder: true,
      },
      (req, res) => handle(req, res)
    )
    .listen(8443, "127.0.0.1", () => {
      console.log("HTTPS server listening on https://localhost:8443");
    });
});
