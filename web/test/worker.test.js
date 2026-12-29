import assert from "node:assert/strict";
import { test } from "node:test";

import { fakeD1 } from "../dev/d1.js";
import { worker } from "../dev/worker.js";

const REPORT = {
  json: { ciphound: "0.1.0", schema: 1, target: "example.com" },
  html:
    '<!doctype html>\n<html lang="en">\n<head>\n<title>example.com: cryptography</title>\n' +
    '</head>\n<body>\n<h2>What to change</h2>\n<p>"a" & b</p>\n</body>\n</html>\n',
};
const NOBODY = `/r/${"A".repeat(43)}`;

/** A website with nothing saved, a fake probe and a fake DNS. No request leaves the test. */
function website(t) {
  const site = {
    dns: { A: ["93.184.216.34"], AAAA: ["2606:2800:220:1:248:1893:25c8:1946"] },
    calls: { dns: [], probe: [] },
  };
  const probe = {
    async fetch(_url, request) {
      site.calls.probe.push(JSON.parse(request.body));
      return Response.json(REPORT);
    },
  };
  site.env = { DB: fakeD1(), SALT: "the salt of the tests", PROBE: { getByName: () => probe } };
  t.mock.method(globalThis, "fetch", async (url) => {
    const asked = new URL(url);
    assert.equal(asked.origin + asked.pathname, "https://cloudflare-dns.com/dns-query");
    const [name, type] = [asked.searchParams.get("name"), asked.searchParams.get("type")];
    site.calls.dns.push(`${type} ${name}`);
    const number = { A: 1, AAAA: 28 }[type];
    const answers = (site.dns[type] ?? []).map((data) => ({ name, type: number, TTL: 60, data }));
    return Response.json({ Status: 0, Answer: answers });
  });
  const ctx = { waitUntil() {} };
  site.send = (path, request) =>
    worker.fetch(new Request(`https://ciphound.example${path}`, request), site.env, ctx);
  site.look = (host) =>
    site.send("/look", {
      method: "POST",
      headers: { "cf-connecting-ip": "198.51.100.7" },
      body: new URLSearchParams({ host }),
    });
  site.erase = (link) => site.send(`${link}/erase`, { method: "POST" });
  return site;
}

test("a private address is refused", async (t) => {
  const site = website(t);
  for (const typed of [
    "10.0.0.1",
    "127.0.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "https://10.0.0.1/",
    "[::1]",
    "::ffff:10.0.0.1",
    "localhost",
  ]) {
    assert.equal((await site.look(typed)).status, 400, typed);
  }
  // Refused before any question: nothing went out.
  assert.deepEqual(site.calls, { dns: [], probe: [] });
});

test("a name whose DNS answer has a private address is refused", async (t) => {
  const site = website(t);
  for (const dns of [
    { A: ["93.184.216.34", "10.0.0.1"] },
    { A: ["127.0.0.1"] },
    { A: ["93.184.216.34"], AAAA: ["fd00::1"] },
    { A: ["93.184.216.34"], AAAA: ["::ffff:192.168.0.1"] },
  ]) {
    site.dns = dns;
    const response = await site.look("example.com");
    assert.equal(response.status, 400, JSON.stringify(dns));
    assert.match(await response.text(), /example\.com is not a public site/);
  }
  assert.deepEqual(site.calls.probe, []);
  // The site was not asked: it is still free for today.
  assert.deepEqual(site.env.DB.rows("SELECT * FROM looks"), []);
});

test("another port is refused", async (t) => {
  const site = website(t);
  for (const typed of ["example.com:8443", "example.com:22", "https://example.com:8443/"]) {
    assert.equal((await site.look(typed)).status, 400, typed);
  }
  assert.deepEqual(site.calls, { dns: [], probe: [] });

  // Port 443 is the one that the probe asks, at the address that DNS gave.
  assert.equal((await site.look("example.com:443")).status, 303);
  assert.deepEqual(site.calls.probe, [{ host: "example.com", address: "93.184.216.34" }]);
});

test("a result needs its link", async (t) => {
  const site = website(t);
  const asked = await site.look("https://Example.com/path");
  assert.equal(asked.status, 303);
  const link = asked.headers.get("location");
  assert.match(link, /^\/r\/[A-Za-z0-9_-]{43}$/);

  const page = await site.send(link);
  assert.equal(page.status, 200);
  const text = await page.text();
  assert.match(text, /<h1>example\.com<\/h1>/);
  assert.match(text, /Erase this result/);
  // The report is text in an attribute of a closed frame: none of it is an element of our page.
  assert.match(text, /<iframe [^>]*sandbox="[^"]*" srcdoc="&lt;!doctype html&gt;/);
  assert.ok(text.includes("&lt;p&gt;&quot;a&quot; &amp; b&lt;/p&gt;"));
  assert.ok(!text.includes("<h2>What to change</h2>"));
  assert.ok(!/sandbox="[^"]*allow-(scripts|same-origin|forms|top-navigation)/.test(text));

  // Another secret, a part of the link, and the folder of the results open nothing.
  for (const path of [NOBODY, link.slice(0, -1), `${link}x`, `${link}/`, "/r/", "/r", "/results"]) {
    assert.equal((await site.send(path)).status, 404, path);
  }
});

test("a result has the headers that keep it out of search engines", async (t) => {
  const site = website(t);
  const link = (await site.look("example.com")).headers.get("location");
  const answers = [await site.send(link), await site.send(NOBODY), await site.erase(link)];
  for (const response of answers) {
    assert.equal(response.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
    assert.equal(response.headers.get("cache-control"), "private, no-store");
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    assert.match(response.headers.get("content-security-policy"), /^default-src 'none'; /);
  }
  const robots = await site.send("/robots.txt");
  assert.equal(await robots.text(), "User-agent: *\nDisallow: /r/\n");
});

test("a result is gone when erased", async (t) => {
  const site = website(t);
  const link = (await site.look("example.com")).headers.get("location");
  assert.equal((await site.send(link)).status, 200);

  const erased = await site.erase(link);
  assert.equal(erased.status, 200);
  assert.match(await erased.text(), /This result is gone/);
  assert.deepEqual(site.env.DB.rows("SELECT id FROM results"), []);

  // The same answer as for a secret that never was.
  const [gone, never] = [await site.send(link), await site.send(NOBODY)];
  assert.equal(gone.status, 404);
  assert.equal(never.status, 404);
  assert.equal(await gone.text(), await never.text());
  assert.equal((await site.erase(link)).status, 404);
});

test("the same site asked twice in a day calls the probe once", async (t) => {
  const site = website(t);
  const first = (await site.look("example.com")).headers.get("location");
  const second = (await site.look("https://EXAMPLE.com/")).headers.get("location");
  assert.equal(site.calls.probe.length, 1);
  assert.deepEqual(site.calls.dns, ["A example.com", "AAAA example.com"]);

  // Each visitor has a link of their own, to the same report.
  assert.match(second, /^\/r\/[A-Za-z0-9_-]{43}$/);
  assert.notEqual(first, second);
  const pages = [await (await site.send(first)).text(), await (await site.send(second)).text()];
  assert.equal(pages[0].replaceAll(first, ""), pages[1].replaceAll(second, ""));

  // Erasing one link leaves the other.
  assert.equal((await site.erase(first)).status, 200);
  assert.equal((await site.send(second)).status, 200);
});
