import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { fakeAssets } from "../dev/assets.js";
import { fakeD1 } from "../dev/d1.js";
import { worker } from "../dev/worker.js";
import { GET, GET_TEXT } from "../src/pages.js";

const REPORT = {
  json: { ciphound: "0.1.0", schema: 1, target: "example.com" },
  html:
    '<!doctype html>\n<html lang="en">\n<head>\n<title>example.com: cryptography</title>\n' +
    '</head>\n<body>\n<h2>What to change</h2>\n<p>"a" & b</p>\n</body>\n</html>\n',
};
const NOBODY = `/r/${"A".repeat(43)}`;

const CRAWLERS = [
  "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
  "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
  "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
  "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
  "Claude-User/1.0",
  "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
  "Perplexity-User/1.0",
  "CCBot/2.0 (https://commoncrawl.org/faq/)",
  "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Bytespider)",
  "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
  "facebookexternalhit/1.1",
  "MistralAI-User/1.0",
  "GoogleOther",
  "ia_archiver",
  "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
  "WhatsApp/2.24",
];
const BROWSERS = [
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
  "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/390.0 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (Linux; Android 14; CUBOT NOTE 50) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36",
  // A person can also use a program of their own.
  "curl/8.17.0",
];

/** A website with nothing saved, a fake probe and a fake DNS. No request leaves the test. */
function website(t) {
  const site = {
    dns: { A: ["93.184.216.34"], AAAA: ["2606:2800:220:1:248:1893:25c8:1946"] },
    calls: { dns: [], probe: [] },
    /** What the probe answers. */
    answer: () => Response.json(REPORT),
  };
  const probe = {
    async fetch(_url, request) {
      site.calls.probe.push(JSON.parse(request.body));
      return site.answer();
    },
  };
  site.env = {
    ASSETS: fakeAssets(),
    DB: fakeD1(),
    SALT: "the salt of the tests",
    PROBE: { getByName: () => probe },
  };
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
    assert.equal(response.headers.get("x-robots-tag"), "noindex, nofollow, noarchive, nosnippet");
    assert.equal(response.headers.get("cache-control"), "private, no-store, no-transform");
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    assert.match(response.headers.get("content-security-policy"), /^default-src 'none'; /);
  }
});

// A copy of the page on a disk has no header.
test("the page of a result says itself that no search engine may keep it", async (t) => {
  const site = website(t);
  const link = (await site.look("example.com")).headers.get("location");
  const text = await (await site.send(link)).text();
  const head = text.split("</head>")[0];
  assert.ok(head.includes('<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">'));
});

/** How a crawler reads robots.txt: its own group, or the one for all. */
function isAllowed(robots, name, path) {
  const groups = robots.trim().split("\n\n").map((group) => group.split("\n"));
  const has = (it) => groups.find((lines) => lines.includes(`User-agent: ${it}`));
  const closed = (has(name) ?? has("*")).filter((line) => line.startsWith("Disallow: "));
  return !closed.some((line) => path.startsWith(line.slice("Disallow: ".length)));
}

test("robots.txt closes the results to every AI, and nothing else", async (t) => {
  const robots = await (await website(t).send("/robots.txt")).text();
  for (const name of ["GPTBot", "ClaudeBot", "CCBot", "PerplexityBot", "Google-Extended", "New"]) {
    assert.equal(isAllowed(robots, name, NOBODY), false, name);
    assert.equal(isAllowed(robots, name, "/"), true, name);
  }
  // These obey "noindex", and only when they can ask for the page. The next test says what they get.
  for (const name of ["Googlebot", "Bingbot", "Applebot", "Yandex"]) {
    assert.equal(isAllowed(robots, name, NOBODY), true, name);
  }
});

test("a crawler never sees a result, nor if there is one", async (t) => {
  const site = website(t);
  const link = (await site.look("example.com")).headers.get("location");
  const as = (agent, path) => site.send(path, { headers: { "user-agent": agent } });
  for (const agent of CRAWLERS) {
    const [there, nowhere] = [await as(agent, link), await as(agent, NOBODY)];
    assert.equal(there.status, 403, agent);
    assert.equal(there.headers.get("x-robots-tag"), "noindex, nofollow, noarchive, nosnippet");
    const text = await there.text();
    assert.ok(!text.includes("example.com:") && !text.includes("<iframe"), agent);
    assert.equal(text, await nowhere.text(), agent);
    // The rest of the website is for all.
    for (const path of ["/", "/about"]) assert.equal((await as(agent, path)).status, 200, agent);
  }
  for (const agent of BROWSERS) assert.equal((await as(agent, link)).status, 200, agent);
});

test("a result is gone 24 hours after the look, to the minute", async (t) => {
  let now = Date.UTC(2026, 11, 29, 16, 5);
  t.mock.method(Date, "now", () => now);
  const site = website(t);
  const HOUR = 60 * 60 * 1000;
  const first = (await site.look("example.com")).headers.get("location");
  const page = await (await site.send(first)).text();
  assert.ok(page.includes(">29 December 2026 at 16:05 UTC</time>"));
  assert.ok(page.includes(">30 December 2026 at 16:05 UTC</time>"));

  // A copy made later does not live longer than the look.
  now += 7 * HOUR;
  const copy = (await site.look("example.com")).headers.get("location");
  now += 17 * HOUR - 1;
  await worker.scheduled({}, site.env, {});
  for (const link of [first, copy]) assert.equal((await site.send(link)).status, 200);

  // The cleaning did not run yet, and nobody can open them any more.
  now += 1;
  for (const link of [first, copy]) assert.equal((await site.send(link)).status, 404);
  assert.equal(site.env.DB.rows("SELECT id FROM results").length, 2);
  await worker.scheduled({}, site.env, {});
  for (const table of ["results", "looks", "visitors"]) {
    assert.deepEqual(site.env.DB.rows(`SELECT * FROM ${table}`), [], table);
  }

  // It is another day: the site can be asked again.
  const next = (await site.look("example.com")).headers.get("location");
  assert.equal((await site.send(next)).status, 200);
  assert.equal(site.calls.probe.length, 2);
});

test("the cleaning runs every ten minutes", () => {
  const settings = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  assert.ok(settings.includes('crons = ["*/10 * * * *"]'));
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

test("a network of IPv6 is not 65,536 visitors", async (t) => {
  const site = website(t);
  site.env.DAILY_LIMIT = "2";
  const look = (address, host) =>
    site.send("/look", {
      method: "POST",
      headers: { "cf-connecting-ip": address },
      body: new URLSearchParams({ host }),
    });
  for (let home = 0; home < 10; home++) {
    assert.equal((await look(`2001:4860:1:${home}::1`, "example.com")).status, 303, home);
  }
  assert.equal((await look("2001:4860:1:99::1", "example.com")).status, 429);
  // The next network, and IPv4, have their own looks.
  assert.equal((await look("2001:4860:2::1", "example.com")).status, 303);
  assert.equal((await look("198.51.100.7", "example.com")).status, 303);
  // Only hashes are kept.
  const kept = JSON.stringify(site.env.DB.rows("SELECT * FROM visitors"));
  assert.ok(!/4860|198\.51|93\.184/.test(kept), kept);
});

test("many names do not send more than a hundred looks to one address", async (t) => {
  const site = website(t);
  site.env.DAILY_LIMIT = "1000";
  for (let at = 0; at < 100; at++) {
    assert.equal((await site.look(`n${at}.example.com`)).status, 303, at);
  }
  const over = await site.look("n100.example.com");
  assert.equal(over.status, 429);
  assert.ok((await over.text()).includes("<h1>This address was asked too often today"));
  assert.equal(site.calls.probe.length, 100);
  // Another address is still asked, and so is a name that already has its result.
  site.dns = { A: ["93.184.216.35"] };
  assert.equal((await site.look("other.example.com")).status, 303);
  assert.equal((await site.look("n1.example.com")).status, 303);
});

// --- the headers ---------------------------------------------------------------------------------

const POLICIES = {
  site:
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  page:
    "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; " +
    "base-uri 'none'; frame-ancestors 'none'",
  result:
    "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; " +
    "frame-src 'self' about: data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

/** The headers that every response has, with the policy of its kind. */
function hasPolicy(response, kind, what) {
  const { headers } = response;
  assert.equal(headers.get("content-security-policy"), POLICIES[kind], what);
  assert.equal(headers.get("x-content-type-options"), "nosniff", what);
  assert.equal(headers.get("referrer-policy"), "no-referrer", what);
  assert.equal(headers.get("strict-transport-security"), "max-age=31536000", what);
}

/**
 * Every page that a look can end with, when it is not a result: what the visitor typed, what is
 * different from the usual website, the status and the title.
 */
const NOTES = [
  ["a bad name", "10.0.0.1", () => {}, 400, "ciphound cannot look at this"],
  [
    "a site that is left out",
    "www.example.com",
    (site) => (site.env.LEFT_OUT = "example.com"),
    403,
    "www.example.com is left out",
  ],
  [
    "no salt",
    "example.com",
    (site) => (site.env.SALT = undefined),
    500,
    "Something failed on our side",
  ],
  [
    "the limit of a visitor",
    "example.com",
    async (site) => {
      site.env.DAILY_LIMIT = "1";
      await site.look("other.example.com");
    },
    429,
    "That is all for today",
  ],
  [
    "a site already asked, with no result",
    "example.com",
    async (site) => site.erase((await site.look("example.com")).headers.get("location")),
    429,
    "example.com was already asked today",
  ],
  [
    "a name that DNS does not know",
    "example.com",
    (site) => (site.dns = {}),
    400,
    "Nothing is called example.com",
  ],
  [
    "a private address",
    "example.com",
    (site) => (site.dns = { A: ["10.0.0.1"] }),
    400,
    "example.com is not a public site",
  ],
  [
    "an address that is left out",
    "other-name.example.com",
    (site) => (site.env.LEFT_OUT = "a.example 93.184.216.34"),
    403,
    "other-name.example.com is left out",
  ],
  [
    "a probe that fails",
    "example.com",
    (site) => (site.answer = () => Response.json({ error: {} }, { status: 500 })),
    502,
    "The look did not work",
  ],
  [
    "a site that does not answer",
    "example.com",
    (site) => (site.answer = () => Response.json({ error: NO_ANSWER })),
    200,
    "example.com does not answer",
  ],
  [
    "a report that is too large",
    "example.com",
    (site) => (site.answer = () => Response.json({ ...REPORT, html: "x".repeat(200_000) })),
    200,
    "The report of example.com is too large to keep",
  ],
];

/** What the probe says of a site that does not answer: the words of the program. */
const NO_ANSWER = {
  ciphound: "0.1.0",
  schema: 1,
  error: {
    code: "no_answer",
    message: "example.com does not answer. port 443: nothing listens there",
    next: "Check the name, or give another port: ciphound example.com:8443",
  },
};

for (const [what, typed, change, status, title] of NOTES) {
  test(`the page for ${what} has its status and its policy`, async (t) => {
    t.mock.method(console, "error", () => {});
    const site = website(t);
    await change(site);
    const response = await site.look(typed);
    assert.equal(response.status, status);
    const text = await response.text();
    assert.ok(text.includes(`<h1>${title}`), text);
    hasPolicy(response, "page", what);
    assert.equal(response.headers.get("cache-control"), "no-store, no-transform");
  });

  test(`the page for ${what} says of the program only where to get it`, async (t) => {
    t.mock.method(console, "error", () => {});
    const site = website(t);
    await change(site);
    const text = await (await site.look(typed)).text();
    assert.ok(!/cargo |brew |uvx|:8443/i.test(text), text);
    assert.ok(!/program/i.test(text.replaceAll(GET_TEXT, "")), text);
    // What to do now is there: the form, with the name that the visitor gave.
    assert.match(text, /<form class="search" method="post" action="\/look">/);
    if (what !== "no salt") assert.ok(text.includes(` value="${typed}"`), text);
    // The whippet never stands next to bad news.
    assert.ok(!/<img|whippet/.test(text), text);
  });
}

test("the page of an error shows the reason, and never the command of the program", async (t) => {
  const site = website(t);
  site.answer = () => Response.json({ error: NO_ANSWER });
  const text = await (await site.look("example.com")).text();
  assert.ok(text.includes("port 443: nothing listens there"));
  assert.ok(text.includes("The site did not answer on port 443. Check the name."));
  assert.ok(!text.includes("give another port"));

  // A code that this website does not know.
  site.answer = () =>
    Response.json({ error: { error: { code: "new", message: "What?", next: "ciphound x" } } });
  const other = await (await site.look("example.org")).text();
  assert.ok(other.includes("The look gave no result."));
  assert.ok(!other.includes("ciphound x"));
});

test("what the visitor typed comes back as text", async (t) => {
  const typed = '"><script>alert(1)</script>';
  const text = await (await website(t).look(typed)).text();
  assert.ok(text.includes('value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"'));
  assert.ok(!text.includes("<script"));
});

// --- the three facts -----------------------------------------------------------------------------

/** The page of a result, for a report with this data. */
async function resultOf(t, json) {
  const site = website(t);
  site.answer = () => Response.json({ ...REPORT, json });
  return (await site.send((await site.look("example.com")).headers.get("location"))).text();
}

/** The report of an invented site, as the program wrote it. */
function saved(name) {
  const text = readFileSync(new URL(`../../tests/saved/${name}.txt`, import.meta.url), "utf8");
  return JSON.parse(text.slice(text.indexOf("--json\n") + 7));
}

const words = (html) => html.replace(/<[^>]+>/g, " ").replaceAll("&#39;", "'").replace(/\s+/g, " ");
const factsIn = (page) => words(page.match(/<dl class="facts">[^]*?<\/dl>/)[0]);

test("a result starts with the three facts of its report", async (t) => {
  const page = await resultOf(t, saved("old"));
  assert.equal(
    factsIn(page).trim(),
    "Certificate weak today RSA-1024 and SHA-1 " +
      "Key exchange not post-quantum X25519 (chosen). " +
      "When only post-quantum was offered, the server cut the connection. " +
      "What is missing 5 changes to make First: TLS 1.0 and TLS 1.1 are still accepted",
  );
  assert.ok(!page.includes("whippet"));
  assert.ok(!page.includes('class="behind"'));
});

/** A report with one certificate, where `change` puts what a test is about. */
function report(change = () => {}) {
  const use = (role, algorithm, post_quantum, certificate = null) => ({
    role, algorithm, post_quantum, certificate, standing: "chosen", state: "fine",
  });
  const site = { name: "example.com", ends: "2027-03-01", public: true, wrong_name: false };
  const port = {
    service: "TLS",
    answers_for: null,
    not_read: [],
    uses: [
      use("key exchange", "X25519MLKEM768", true),
      use("signature", "P-256", false, site),
      use("signature", "SHA-256", null, site),
    ],
  };
  const summary = {
    changes: 0, waits: 0, weak: 0, stops: 0, readable_later: 0, plan: 1, cant_tell: 0, fine: 2,
    not_read: 0,
  };
  const made = { schema: 1, date: "2026-12-29", summary, ports: [port], fixes: [], waits: [] };
  change(made, port);
  return made;
}

const UNANSWERED = { what: "post-quantum", reason: "the server cut" };

test("each fact is what the report says, and a doubt is never a yes", async (t) => {
  const say = async (change) => factsIn(await resultOf(t, report(change)));
  assert.ok(
    (await say()).includes(
      "Certificate no refusal announced P-256: not post-quantum yet. " +
        "Key exchange post-quantum X25519MLKEM768 (chosen) What is missing Nothing to change today",
    ),
  );

  for (const [what, change, expected] of [
    ["another exchange", (_, port) => (port.uses[0].post_quantum = false), "not post-quantum X"],
    ["an unknown name", (_, port) => (port.uses[0].post_quantum = null), "can't tell X"],
    ["an older probe", (_, port) => delete port.uses[0].post_quantum, "can't tell X"],
    ["no exchange", (_, port) => port.uses.shift(), "can't tell What"],
    ["only offered", (_, port) => (port.uses[0].standing = "offered"), "can't tell What"],
    [
      "no answer to post-quantum",
      (_, port) => port.not_read.push(UNANSWERED),
      "can't tell X25519MLKEM768 (chosen). When only post-quantum was offered, the server cut.",
    ],
    [
      "no answer to post-quantum, and another exchange",
      (_, port) => {
        port.uses[0].post_quantum = false;
        port.not_read.push(UNANSWERED);
      },
      "not post-quantum X25519MLKEM768 (chosen). When only post-quantum was offered, the server cut.",
    ],
    [
      "no answer to post-quantum, and an unknown name",
      (_, port) => {
        port.uses[0].post_quantum = null;
        port.not_read.push(UNANSWERED);
      },
      "can't tell X25519MLKEM768 (chosen). When only post-quantum was offered, the server cut.",
    ],
    [
      "no answer to post-quantum, and no exchange",
      (_, port) => {
        port.uses.shift();
        port.not_read.push(UNANSWERED);
      },
      "can't tell When only post-quantum was offered, the server cut.",
    ],
  ]) {
    assert.ok((await say(change)).includes(`Key exchange ${expected}`), what);
  }

  const key = (port, at) => port.uses.filter((use) => use.role !== "key exchange")[at];
  const above = { role: "authority", algorithm: "P-384", post_quantum: false, standing: "chosen" };
  for (const [what, change, expected] of [
    ["a new key", (_, port) => (key(port, 0).post_quantum = true), "P-256: post-quantum."],
    [
      "a new key under an old authority",
      (_, port) => {
        key(port, 0).post_quantum = true;
        port.uses.push({ ...above, state: "plan", certificate: { name: "R1" } });
      },
      "P-384, in an authority above it: not post-quantum yet.",
    ],
    [
      "a new key under an authority that nobody knows",
      (_, port) => {
        key(port, 0).post_quantum = true;
        port.uses.push({ ...above, post_quantum: null, certificate: { name: "R1" } });
      },
      "If it is post-quantum: can't tell.",
    ],
    [
      "an unknown key",
      (_, port) => (key(port, 0).post_quantum = null),
      "If it is post-quantum: can't tell.",
    ],
  ]) {
    const text = await say(change);
    assert.ok(text.includes(`Certificate no refusal announced ${expected}`), `${what}: ${text}`);
  }

  for (const [what, change, expected] of [
    ["one of each", { changes: 1, waits: 1 }, "1 change to make 1 waits for someone else. First: A"],
    ["only waiting", { waits: 2 }, "2 wait for someone else First: A"],
    ["weak, with no change", { weak: 1 }, "no change found But something is weak, or stops."],
    ["a doubt", { cant_tell: 1 }, "no change found But something could not be read."],
    ["not read", { not_read: 1 }, "no change found But something could not be read."],
  ]) {
    const text = await say((made) => {
      Object.assign(made.summary, change);
      if (change.changes) made.fixes = [{ title: "A" }, { title: "B" }];
      if (change.waits) made.waits = [{ title: change.changes ? "C" : "A" }];
    });
    assert.ok(text.includes(`What is missing ${expected}`), `${what}: ${text}`);
  }
});

/** The question of the first page. A certificate that nobody read whole never gets a good answer. */
test("the first fact says if browsers refuse the certificate, and when", async (t) => {
  const refuse = (...pairs) => pairs.map(([who, when]) => ({ who, when }));
  const march = ["Chrome", "Edge", "Apple"].map((who) => [who, "2027-03-15"]);
  const above = (name, changes) => ({
    role: "authority", algorithm: "P-256", post_quantum: false, standing: "chosen",
    state: "stops", changes, certificate: { name, public: true },
  });
  const sites = (port) => port.uses.filter((use) => use.role === "signature");
  for (const [what, change, expected] of [
    [
      "an authority that stops",
      (port) => port.uses.push(above("I <1>", refuse(...march))),
      "stops on 15 March 2027 Chrome, Edge and Apple refuse the P-256 key of I &lt;1&gt;, above it.",
    ],
    [
      "a root that stops first",
      (port) =>
        port.uses.push(
          above("I1", refuse(...march)),
          above("R1", refuse(["Windows", "2027-02-23"], ...march)),
        ),
      "stops on 23 February 2027 Windows refuses the P-256 key of R1, above it.",
    ],
    [
      "a refusal without a day",
      (port) => port.uses.push(above("I1", refuse(["Somebody", "next release"]))),
      "can't tell The report says why.",
    ],
    [
      "one that ended",
      (port) => (sites(port)[0].certificate.ends = "2026-12-28"),
      "ended On 28 December 2026. Browsers refuse it.",
    ],
    ["a weak key", (port) => (sites(port)[0].state = "weak"), "weak today P-256 Key"],
    [
      "one that nobody public signed",
      (port) => (sites(port)[0].certificate.public = false),
      "not for browsers No public authority signed it.",
    ],
    [
      "the one of another site",
      (port) => (sites(port)[0].certificate.wrong_name = true),
      "not for this name It is the one of example.com. Browsers refuse it.",
    ],
    [
      "an authority that was not sent",
      (port) => port.not_read.push({ what: "the authority of the certificate", reason: "it is new" }),
      "can't tell It is new.",
    ],
    ["an unknown authority", (port) => (sites(port)[0].state = "cant_tell"), "can't tell The report"],
    ["an older probe", (port) => delete sites(port)[0].certificate.public, "can't tell The report"],
    ["no certificate", (port) => port.uses.splice(1), "can't tell The report says why."],
  ]) {
    const page = await resultOf(t, report((_, port) => change(port)));
    const text = factsIn(page);
    assert.ok(text.includes(`Certificate ${expected}`), `${what}: ${text}`);
    assert.ok(!text.includes("Nothing to change"), `${what}: ${text}`);
    assert.ok(!page.includes("/img/whippet."), what);
  }
});

test("a change that is a choice does not say that it has to be made", async (t) => {
  const say = async (...risks) =>
    factsIn(
      await resultOf(t, report((made) => {
        made.summary.changes = risks.length;
        made.fixes = risks.map((risk) => ({ title: "A", risk }));
      })),
    );
  assert.ok((await say("your call")).includes("What is missing 1 change, your call First: A"));
  assert.ok((await say("your call", "your call")).includes("2 changes, your call First: A"));
  assert.ok((await say("test it", "your call")).includes("2 changes to make First: A"));
  // Nor when something is weak today, or stops: this is never only a choice.
  const saysOf = async (...states) =>
    factsIn(
      await resultOf(t, report((made) => {
        made.summary.changes = states.length;
        made.fixes = states.map((state) => ({ title: "A", risk: "your call", state }));
      })),
    );
  assert.ok((await saysOf("readable_later")).includes("1 change, your call First: A"));
  for (const state of ["weak", "stops"]) {
    assert.ok((await saysOf(state)).includes("1 change to make First: A"), state);
    assert.ok((await saysOf("readable_later", state)).includes("2 changes to make First: A"), state);
  }
});

test("the whippet only comes when there is nothing to change", async (t) => {
  const isThere = async (change) => (await resultOf(t, report(change))).includes("/img/whippet.");
  const good = await resultOf(t, report());
  assert.ok(good.includes("<b>Nothing to change today</b>"));
  assert.ok(good.includes("/img/whippet."));
  // Apart from the facts, where another answer can be a "not".
  assert.ok(!good.match(/<dl class="facts">[^]*?<\/dl>/)[0].includes("<img"));
  for (const name of ["changes", "waits", "weak", "stops", "readable_later", "cant_tell", "not_read"]) {
    const change = (made) => {
      made.summary[name] = 1;
      made.fixes = [{ title: "A" }];
    };
    assert.equal(await isThere(change), false, name);
  }
});

test("a result says when a CDN answered", async (t) => {
  const page = await resultOf(t, report((_, port) => (port.answers_for = "Cloudflare <x>")));
  assert.ok(words(page).includes("This is the answer of Cloudflare &lt;x&gt;, not of your server."));
});

test("a link of the report to its own text stays in the frame", async (t) => {
  const site = website(t);
  const html = '<head>\n</head><a href="#more">2 more changes</a><a href="https://a.example/">a</a>';
  site.answer = () => Response.json({ ...REPORT, html });
  const page = await (await site.send((await site.look("a.example")).headers.get("location"))).text();
  const frame = page.match(/srcdoc="([^"]*)"/)[1].replaceAll("&quot;", '"');
  assert.ok(frame.includes('a target="_self" href="about:srcdoc#more"'), frame);
  assert.ok(frame.includes('base target="_blank"') && frame.includes('a href="https://a.example/"'));
});

test("a report whose data cannot be read is shown alone", async (t) => {
  for (const [what, json] of [
    ["nothing", null],
    ["a text", "report"],
    ["no summary", { schema: 1 }],
    ["another number", report((made) => (made.schema = 2))],
    ["a count that is not one", report((made) => (made.summary.changes = "2"))],
    ["no TLS", report((_, port) => (port.service = "SSH"))],
    ["a port with no uses", report((_, port) => delete port.uses)],
  ]) {
    const page = await resultOf(t, json);
    assert.ok(!page.includes('class="facts"') && !page.includes("whippet"), what);
    assert.ok(page.includes("<iframe") && page.includes("Erase this result"), what);
  }
});

test("/about says who is responsible, and where to write", async (t) => {
  const site = website(t);
  site.env.CONTACT = "somebody@example.com";
  const page = await (await site.send("/about")).text();
  const text = words(page);
  for (const it of [
    "WELVET SASU, SIREN 910 403 120",
    "WELVET SASU is responsible for this data",
    "Cloudflare, Inc. is in the United States, so this data can go there.",
    "EU-US Data Privacy Framework",
    "24 hours after the look",
    "CNIL",
  ]) {
    assert.ok(text.includes(it), it);
  }
  assert.ok(page.includes('<a href="mailto:somebody@example.com">'));
  assert.ok(page.includes(GET));
  for (const id of ["legal", "data"]) assert.ok(page.includes(` id="${id}"`), id);
  assert.ok(!/cargo |brew |uvx|TO FILL/i.test(page));
});

test("each route has its policy", async (t) => {
  const site = website(t);
  const asked = await site.look("example.com");
  assert.equal(asked.status, 303);
  hasPolicy(asked, "page", "the way to a result");
  const link = asked.headers.get("location");
  const foreign = { method: "POST", headers: { "sec-fetch-site": "cross-site" } };
  for (const [path, request, status, kind] of [
    ["/", {}, 200, "site"],
    ["/", { method: "HEAD" }, 200, "site"],
    ["/index.html", {}, 307, "site"],
    ["/fonts/OFL.txt", {}, 200, "site"],
    ["/about", {}, 200, "page"],
    ["/robots.txt", {}, 200, "page"],
    ["/nothing", {}, 404, "page"],
    ["/css/nothing.css", {}, 404, "page"],
    ["/%2e%2e/wrangler.toml", {}, 404, "page"],
    ["/..%2fwrangler.toml", {}, 404, "page"],
    ["/%ff", {}, 404, "page"],
    ["/", { method: "POST" }, 404, "page"],
    ["/look", {}, 404, "page"],
    ["/look", foreign, 403, "page"],
    [NOBODY, {}, 404, "page"],
    [link, {}, 200, "result"],
    [link, { method: "HEAD" }, 200, "result"],
    [`${link}/erase`, foreign, 403, "page"],
    [`${link}/erase`, { method: "POST" }, 200, "page"],
    [`${link}/erase`, { method: "POST" }, 404, "page"],
  ]) {
    const what = `${request.method ?? "GET"} ${path}`;
    const response = await site.send(path, request);
    assert.equal(response.status, status, what);
    hasPolicy(response, kind, what);
  }
});

test("a browser keeps the files, and asks again for the first page", async (t) => {
  const site = website(t);
  const first = await site.send("/");
  assert.equal(first.headers.get("cache-control"), "public, max-age=0, must-revalidate, no-transform");
  const files = (await first.text()).match(/\/(?:css|js|fonts|img)\/[\w.-]+/g);
  assert.ok(files.length > 3);
  for (const path of new Set(files)) {
    const response = await site.send(path);
    assert.equal(response.status, 200, path);
    assert.equal(response.headers.get("cache-control"), "public, max-age=31536000, immutable");
    hasPolicy(response, "site", path);
  }
  // A page that is not there is not kept for a year.
  const gone = await site.send("/css/nothing.css");
  assert.equal(gone.headers.get("cache-control"), "no-transform");

  const etag = first.headers.get("etag");
  const again = await site.send("/", { headers: { "if-none-match": etag } });
  assert.equal(again.status, 304);
  hasPolicy(again, "site", "a page that did not change");
});
