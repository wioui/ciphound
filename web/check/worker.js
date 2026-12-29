// Can a container of Cloudflare connect to a site that is behind Cloudflare?
//
// A Worker cannot: its sockets are refused for the addresses of Cloudflare. Nothing in the
// documentation says it for a container. So this asks: it starts a container, opens a TLS
// connection to a few sites from inside it, and prints what happened.
//
// Written after the documentation of 29 December 2026, and never run. It is deployed once, by
// hand, then deleted.

import { DurableObject } from "cloudflare:workers";

// The first three are behind Cloudflare. The others are not: they show that the test works.
const SITES = [
  "www.cloudflare.com",
  "example.com",
  "discord.com",
  "www.wikipedia.org",
  "github.com",
  "www.google.com",
];

// The ranges that Cloudflare publishes at https://www.cloudflare.com/ips/, read on 29 December
// 2026. An answer says for each address if it is in one of them.
const RANGES = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
  "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
  "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13",
  "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
  "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
];

// This runs in the container, with the Node of the image. It only opens connections and reads
// what TLS agreed on: no request for a page.
const SCRIPT = `
const dns = require("node:dns").promises;
const net = require("node:net");
const tls = require("node:tls");
const [sites, ranges] = JSON.parse(process.argv[1]);
const list = new net.BlockList();
for (const range of ranges) {
  const [address, bits] = range.split("/");
  list.addSubnet(address, Number(bits), address.includes(":") ? "ipv6" : "ipv4");
}
const connect = (name, address) => new Promise((resolve) => {
  const started = Date.now();
  // The image has no list of authorities. The question is the connection, not the certificate.
  const socket = tls.connect({
    host: address,
    port: 443,
    servername: name,
    rejectUnauthorized: false,
  });
  const done = (answer) => {
    socket.destroy();
    resolve({ ...answer, ms: Date.now() - started });
  };
  socket.setTimeout(5000, () => done({ connected: false, why: "no answer in 5 seconds" }));
  socket.once("error", (error) => done({ connected: false, why: error.code || error.message }));
  socket.once("secureConnect", () => done({ connected: true, tls: socket.getProtocol() }));
});
(async () => {
  const lines = [];
  for (const name of sites) {
    for (const family of [4, 6]) {
      const line = { site: name, family: "IPv" + family };
      try {
        // A real question to DNS. The lookup of the system can give an IPv4 address as IPv6.
        const addresses = await (family === 6 ? dns.resolve6(name) : dns.resolve4(name));
        line.address = addresses[0];
        line.cloudflare = list.check(line.address, family === 6 ? "ipv6" : "ipv4");
        Object.assign(line, await connect(name, line.address));
      } catch (error) {
        line.connected = false;
        line.why = "no address: " + (error.code || error.message);
      }
      lines.push(line);
    }
  }
  console.log(JSON.stringify(lines));
})();
`;

/** The sentence at the top of the answer. A doubt is said as a doubt. */
function conclude(lines) {
  const words = [];
  for (const family of ["IPv4", "IPv6"]) {
    const of = (isCloudflare) =>
      lines.filter((line) => line.family === family && line.cloudflare === isCloudflare);
    const count = (list) => list.filter((line) => line.connected).length;
    const [behind, others] = [of(true), of(false)];
    if (behind.length === 0) {
      words.push(`${family}: can't tell, no site behind Cloudflare gave an address`);
    } else if (count(behind) === behind.length) {
      words.push(`${family}: yes, it connects to sites behind Cloudflare`);
    } else if (count(behind) > 0) {
      words.push(`${family}: only to some sites behind Cloudflare, read the lines`);
    } else if (count(others) === 0) {
      // Nothing answers: that says nothing about Cloudflare.
      words.push(`${family}: can't tell, the container reached no other site either`);
    } else {
      words.push(`${family}: no, it connects to other sites and not to those behind Cloudflare`);
    }
  }
  return words;
}

export class Check extends DurableObject {
  async fetch() {
    const container = this.ctx.container;
    if (!container.running) {
      container.start({
        image: "cloudflare/debian-trixie",
        entrypoint: ["sleep", "infinity"],
        enableInternet: true,
      });
    }
    try {
      // exec waits for a container that is still starting.
      const run = await container.exec(["node", "-e", SCRIPT, JSON.stringify([SITES, RANGES])]);
      const output = await run.output();
      const said = new TextDecoder().decode(output.stdout);
      const failed = new TextDecoder().decode(output.stderr);
      if (output.exitCode !== 0 || said.trim() === "") {
        const answer = ["can't tell, the test itself failed"];
        return Response.json({ answer, failed }, { status: 500 });
      }
      const lines = JSON.parse(said);
      return new Response(`${JSON.stringify({ answer: conclude(lines), lines }, null, 2)}\n`, {
        headers: { "content-type": "application/json" },
      });
    } finally {
      // A container that runs is paid for.
      await container.destroy();
    }
  }
}

export default {
  fetch(request, env) {
    // Only the first page starts a container: a browser also asks for an icon.
    if (new URL(request.url).pathname !== "/") return new Response("Not here\n", { status: 404 });
    return env.CHECK.getByName("check").fetch(request);
  },
};
