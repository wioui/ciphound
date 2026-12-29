// The website on this machine, without Wrangler and without an account:
//
//   cargo run --features probe --bin ciphound-probe
//   node web/dev/serve.js
//
// Node plays Cloudflare: its own HTTP server, SQLite in memory for D1, and web/public/ read from
// the disk. So the results are gone when it stops. A file of web/public/ that changes is there at
// once, and a change of the Worker needs a new start. The Worker, the probe and the question to DNS
// are the real ones.

import { createServer } from "node:http";
import { Readable } from "node:stream";

import { fakeAssets } from "./assets.js";
import { fakeD1 } from "./d1.js";
import { worker } from "./worker.js";

const port = Number(process.env.PORT) || 8787;
const env = {
  ASSETS: fakeAssets(),
  DB: fakeD1(),
  SALT: "only for this machine",
  PROBE_URL: process.env.PROBE_URL || "http://127.0.0.1:8080",
  PROBE_KEY: process.env.PROBE_KEY,
  CONTACT: process.env.CONTACT,
  DAILY_LIMIT: process.env.DAILY_LIMIT,
  LEFT_OUT: process.env.LEFT_OUT,
};
// Node has no visitor who can leave before the end: nothing to keep alive.
const ctx = { waitUntil() {} };

const server = createServer(async (asked, answer) => {
  const headers = new Headers();
  for (const [name, value] of Object.entries(asked.headers)) {
    headers.set(name, [value].flat().join(", "));
  }
  headers.set("cf-connecting-ip", asked.socket.remoteAddress ?? "");
  const hasBody = asked.method !== "GET" && asked.method !== "HEAD";
  const request = new Request(`http://${asked.headers.host}${asked.url}`, {
    method: asked.method,
    headers,
    body: hasBody ? Readable.toWeb(asked) : undefined,
    duplex: "half",
  });
  const response = await worker.fetch(request, env, ctx);
  answer.writeHead(response.status, Object.fromEntries(response.headers));
  answer.end(Buffer.from(await response.arrayBuffer()));
});
// Only this machine can reach it.
server.listen(port, "127.0.0.1", () => {
  console.log(`ciphound is at http://127.0.0.1:${port}, with the probe at ${env.PROBE_URL}`);
});
