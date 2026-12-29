const fs = require("node:fs");
const https = require("node:https");
const tls = require("node:tls");

const server = tls.createServer({
  key: fs.readFileSync("/etc/shop/key.pem"),
  cert: fs.readFileSync("/etc/shop/cert.pem"),
  minVersion: "TLSv1",
  ciphers: "RC4-SHA:AES128-GCM-SHA256:!aNULL",
  ecdhCurve: "prime256v1",
});

function ask(path, done) {
  // "DES" in a text is nothing.
  https.get({ host: "stock.shop.example", path, rejectUnauthorized: false }, done);
}

module.exports = { server, ask };
