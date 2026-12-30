// The website: the pages, the limits and the saved results. The look itself runs in the probe.
//
//   browser ─► this Worker ─► the probe ─► site:443
//                  └─► D1: results, for 24 hours

import { factsOf } from "./facts.js";
import {
  cleanHost, isAddressLeftOut, isCrawler, isLeftOut, networkOf, pickAddress, visitorOf,
} from "./guard.js";
import * as pages from "./pages.js";

// Cloudflare looks for the class of the container in the module that it starts.
export { Probe } from "./container.js";

/** A result is gone after this time, counted from the look. */
const KEPT = 24 * 60 * 60 * 1000;
/** The form sends less than this. */
const FORM = 4096;
/** The probe gives itself 20 seconds, and its container needs a few more to start. */
const PATIENCE = 45 * 1000;
/**
 * The report of a usual site is 25 KB. A site can make its own as long as it likes, and each visitor
 * who asks for it gets a copy: larger, a few hundred visitors would fill the database.
 */
const LARGEST = 200_000;
/** A network of IPv6 has the looks of this many visitors. */
const NEIGHBOURS = 5;
/** Looks at one address in a day. The sites of a CDN share theirs. */
const ADDRESS_LIMIT = 100;
const DNS = "https://cloudflare-dns.com/dns-query";

/** What a page may load and do. Every response gets one of the three, and they are only here. */
const POLICIES = {
  // The files of web/public/: the first page, and what the pages load.
  site:
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; " +
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  // What pages.js writes, and all the rest. No script.
  page:
    "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; " +
    "base-uri 'none'; frame-ancestors 'none'",
  // The frame of the report is "about:srcdoc", and its calendar links are "data:". It inherits
  // this policy, and its style is inside.
  result:
    "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; " +
    "frame-src 'self' about: data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};
const POLICY = "content-security-policy";
/** No search engine keeps the page, a copy of it, or a piece of it for an answer written by an AI. */
const PRIVATE = "noindex, nofollow, noarchive, nosnippet";
/** A new content is a new name (web/dev/names.js): a browser can keep these files. */
const KEPT_FILES = /^\/(?:css|js|fonts|img)\//;

/**
 * Nobody else than a person opens a result. The first ones only forget a page when they can read
 * "noindex" on it, so they may ask: they get a page that says no. All the others, and every AI, are
 * told to stay out of /r/. The rest of the website is open to all.
 */
const ROBOTS = `User-agent: Googlebot
User-agent: Bingbot
User-agent: Applebot
User-agent: Yandex
Allow: /

User-agent: *
Disallow: /r/
`;

const COUNT =
  "INSERT INTO visitors (day, visitor, count) VALUES (?, ?, 1) " +
  "ON CONFLICT (day, visitor) DO UPDATE SET count = count + 1 RETURNING count";
const TAKE = "INSERT OR IGNORE INTO looks (day, host) VALUES (?, ?)";
const FREE = "DELETE FROM looks WHERE day = ? AND host = ?";
const SAVE = "INSERT INTO results (id, host, day, json, html, created) VALUES (?, ?, ?, ?, ?, ?)";
const COPY =
  // The hour of the look goes with it: a copy does not make a result live longer.
  "INSERT INTO results (id, host, day, json, html, created) " +
  "SELECT ?, host, day, json, html, created FROM results WHERE day = ? AND host = ? LIMIT 1";
const OPEN = "SELECT host, json, html, created FROM results WHERE id = ? AND created > ?";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    let response;
    try {
      response = await route(request, url, env, ctx);
    } catch (error) {
      // An error can name a site: it goes to the logs, never to the page.
      console.error(error);
      response = note(500, "Something failed on our side", "Try again in a minute.");
    }
    const headers = response.headers;
    if (!headers.has(POLICY)) headers.set(POLICY, POLICIES.page);
    headers.set("x-content-type-options", "nosniff");
    headers.set("referrer-policy", "no-referrer");
    headers.set("strict-transport-security", "max-age=31536000");
    if (url.pathname.startsWith("/r/")) {
      headers.set("x-robots-tag", PRIVATE);
      headers.set("cache-control", "private, no-store");
    } else if (request.method === "POST") {
      // The answer to a look holds the secret of a result.
      headers.set("cache-control", "no-store");
    }
    if (headers.get("content-type")?.startsWith("text/html")) {
      // Without this word, Cloudflare can write in a page: a script that counts visitors, and a
      // mail address that only a script can read.
      const kept = headers.get("cache-control");
      headers.set("cache-control", kept ? `${kept}, no-transform` : "no-transform");
    }
    return response;
  },

  /** Every ten minutes: erase what is 24 hours old. Its link stops at the minute: see `show`. */
  async scheduled(_event, env, _ctx) {
    const now = Date.now();
    const today = dayOf(now);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM results WHERE created <= ?").bind(now - KEPT),
      // Only today counts for the limits. The hashes of visitors do not stay longer.
      env.DB.prepare("DELETE FROM looks WHERE day < ?").bind(today),
      env.DB.prepare("DELETE FROM visitors WHERE day < ?").bind(today),
    ]);
  },
};

async function route(request, url, env, ctx) {
  const path = url.pathname;
  const method = request.method === "HEAD" ? "GET" : request.method;
  if (method === "GET" && path === "/about") return html(200, pages.about(env.CONTACT));
  if (method === "GET" && path === "/robots.txt") {
    const type = { "content-type": "text/plain; charset=utf-8" };
    return new Response(ROBOTS, { headers: type });
  }
  // Before any question to the database: the answer says nothing of the link.
  if (path.startsWith("/r/") && isCrawler(request.headers.get("user-agent"))) {
    return note(403, "A result is private", "It is not for search engines, and not for AI.");
  }
  // A browser says where a form comes from. The form of another website is not ours.
  const from = request.headers.get("sec-fetch-site");
  if (method === "POST" && from !== null && from !== "same-origin" && from !== "none") {
    return note(403, "This form is not ours", "Type the name of the site on this website.");
  }
  if (method === "POST" && path === "/look") return look(request, env, ctx);
  const [, secret, action] = path.match(/^\/r\/([A-Za-z0-9_-]{43})(\/erase)?$/) ?? [];
  if (secret && method === "GET" && !action) return show(env, secret);
  if (secret && method === "POST" && action) return erase(env, secret);
  if (path.startsWith("/r/")) return missing();
  const found = method === "GET" ? await file(request, path, env) : null;
  if (found) return found;
  return note(404, "There is no page here", "The name of a site goes in this field.");
}

/** A file of web/public/, or null when there is none. */
async function file(request, path, env) {
  const found = await env.ASSETS.fetch(request);
  if (found.status === 404) return null;
  // The headers of this answer are locked: only a copy can change.
  const response = new Response(found.body, found);
  response.headers.set(POLICY, POLICIES.site);
  if (KEPT_FILES.test(path)) {
    response.headers.set("cache-control", "public, max-age=31536000, immutable");
  }
  return response;
}

function html(status, body, policy = POLICIES.page) {
  const headers = { "content-type": "text/html; charset=utf-8", [POLICY]: policy };
  return new Response(body, { status, headers });
}

/** `typed` is what the visitor typed: the form of the page shows it again. */
function note(status, title, text, typed) {
  return html(status, pages.note(title, text, typed));
}

/** The same answer for a secret that never was and for an erased one. */
function missing() {
  return note(404, "There is no result here", "It was erased, it is more than 24 hours old, or its link is not whole.");
}

function redirect(path) {
  return new Response(null, { status: 303, headers: { location: path } });
}

// --- a look --------------------------------------------------------------------------------------

async function look(request, env, ctx) {
  const written = await typed(request);
  const host = cleanHost(written);
  if (!host) {
    const text =
      "Give the name of a public site, such as example.com. An address, another port than 443 " +
      "and the names of private networks are refused. A name with other letters than a to z " +
      "needs its ASCII form, the one that starts with xn--.";
    return note(400, "ciphound cannot look at this", text, written);
  }
  if (isLeftOut(host, env.LEFT_OUT)) {
    return note(403, `${host} is left out`, "Its owner asked ciphound not to look at it.", written);
  }
  if (!env.SALT) {
    throw new Error("SALT is not set: the addresses of the visitors would not be hidden");
  }
  const now = Date.now();
  const day = dayOf(now);

  const limit = Number(env.DAILY_LIMIT) || 20;
  const from = request.headers.get("cf-connecting-ip");
  const network = networkOf(from);
  const isOver =
    (await counted(env, day, visitorOf(from))) > limit ||
    (network !== null && (await counted(env, day, network)) > limit * NEIGHBOURS);
  if (isOver) {
    const text =
      `One visitor can ask for ${limit} looks a day. Come back tomorrow. ${pages.GET_TEXT} ` +
      "It has no limit, and it asks from your machine.";
    return note(429, "That is all for today", text, written);
  }

  // The first visitor of the day takes the look of this site. The others get a copy of its result.
  const taken = await env.DB.prepare(TAKE).bind(day, host).run();
  if (taken.meta.changes !== 1) return copy(env, host, day);

  // A visitor who leaves must not stop the look: the site would stay taken, with no result.
  const work = finish(env, host, day, now);
  ctx.waitUntil(work.catch(() => {}));
  return work;
}

/** One more look today for a visitor, a network or the address of a site: how many it has now. */
async function counted(env, day, who) {
  return env.DB.prepare(COUNT).bind(day, await hashed(env.SALT, day, who)).first("count");
}

/** What the visitor typed in the form, or null. */
async function typed(request) {
  const type = request.headers.get("content-type") ?? "";
  if (!type.startsWith("application/x-www-form-urlencoded") || !request.body) return null;
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for await (const bytes of request.body) {
    size += bytes.length;
    if (size > FORM) return null;
    text += decoder.decode(bytes, { stream: true });
  }
  return new URLSearchParams(text).get("host");
}

/** A new link to the result that this site already has today. */
async function copy(env, host, day) {
  const secret = newSecret();
  const copied = await env.DB.prepare(COPY).bind(secret, day, host).run();
  if (copied.meta.changes === 1) return redirect(`/r/${secret}`);
  const text =
    "ciphound asks a site once a day, and it has no result to show: the look is not finished, " +
    "the site did not answer, or the result was erased. Try again in a minute, then tomorrow.";
  return note(429, `${host} was already asked today`, text, host);
}

/** Asks the site, saves the result, and sends the visitor to its secret link. */
async function finish(env, host, day, now) {
  let found;
  try {
    found = await ask(env, host, day);
  } catch (error) {
    console.error(error);
    found = { page: note(502, "The look did not work", "It failed on our side. Try again.", host) };
  }
  if (found.page) {
    // No answer from the site, and the fault is not its own: the next visitor may ask.
    await env.DB.prepare(FREE).bind(day, host).run();
    return found.page;
  }
  if (found.error) {
    const text = `${found.error.next} ciphound asks a site once a day: the next look is tomorrow.`;
    return note(200, found.error.message, text, host);
  }
  const secret = newSecret();
  await env.DB.prepare(SAVE).bind(secret, host, day, found.json, found.html, now).run();
  return redirect(`/r/${secret}`);
}

/**
 * Resolves the name once, and gives the probe that one address to look at.
 *
 * The answer is `page` when the site was not asked, `error` when it was asked and told nothing,
 * and the report when it answered. An exception means that our side failed.
 */
async function ask(env, host, day) {
  const answers = await resolve(host);
  if (!answers.some((answer) => answer?.type === 1 || answer?.type === 28)) {
    return { page: note(400, `Nothing is called ${host}`, "Check the name.", host) };
  }
  const address = pickAddress(answers);
  if (!address) {
    const text =
      "One of its addresses is private or reserved, and ciphound only looks at public addresses.";
    return { page: note(400, `${host} is not a public site`, text, host) };
  }
  if (isAddressLeftOut(address, env.LEFT_OUT)) {
    const text = "The owner of its address asked ciphound not to look at it.";
    return { page: note(403, `${host} is left out`, text, host) };
  }
  // Anybody can make a thousand names that lead to the machine of somebody else.
  if ((await counted(env, day, `site ${visitorOf(address)}`)) > ADDRESS_LIMIT) {
    const text =
      `${host} shares its address with other sites, and ciphound asks one address ` +
      `${ADDRESS_LIMIT} times a day. Come back tomorrow.`;
    return { page: note(429, "This address was asked too often today", text, host) };
  }

  const response = await askProbe(env, host, address);
  const answer = await response.json();
  if (response.status !== 200) {
    throw new Error(`The probe answered ${response.status}: ${answer?.error?.message}`);
  }
  if (answer.error) {
    const error = answer.error.error ?? answer.error;
    // Its own "next" is for the program: it can name a command, and nobody has it here.
    const next = NEXT[error.code] ?? "The look gave no result.";
    return { error: { message: String(error.message ?? ""), next } };
  }
  const json = JSON.stringify(answer.json);
  if (typeof answer.html !== "string" || typeof json !== "string") {
    throw new Error("The probe sent no report");
  }
  if (new TextEncoder().encode(json + answer.html).length > LARGEST) {
    // The site was asked: it is not asked again today.
    const next = `${pages.GET_TEXT} It keeps nothing, so it has no such limit.`;
    return { error: { message: `The report of ${host} is too large to keep`, next } };
  }
  return { json, html: answer.html };
}

/** What to do about an error of the probe, by its code (docs/json.md). */
const NEXT = {
  no_answer: "The site did not answer on port 443. Check the name.",
};

/** The answers of DNS for a name: its A records, then its AAAA records. One question for each. */
async function resolve(host) {
  const one = async (type) => {
    const response = await fetch(`${DNS}?name=${encodeURIComponent(host)}&type=${type}`, {
      headers: { accept: "application/dns-json" },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(`DNS answered ${response.status}`);
    const answer = await response.json();
    // 0 is an answer and 3 is "no such name". Another code is a failure: never "no such name".
    if (answer.Status !== 0 && answer.Status !== 3) {
      throw new Error(`DNS failed with the code ${answer.Status}`);
    }
    return Array.isArray(answer.Answer) ? answer.Answer : [];
  };
  const [four, six] = await Promise.all([one("A"), one("AAAA")]);
  return [...four, ...six];
}

/** The probe: the container, or the address in PROBE_URL when it runs somewhere else. */
function askProbe(env, host, address) {
  const request = {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ host, address }),
    signal: AbortSignal.timeout(PATIENCE),
  };
  if (env.PROBE_URL) {
    if (env.PROBE_KEY) request.headers.authorization = `Bearer ${env.PROBE_KEY}`;
    return fetch(new URL("/look", env.PROBE_URL), request);
  }
  return env.PROBE.getByName("probe").fetch("http://container/look", request);
}

// --- a result ------------------------------------------------------------------------------------

async function show(env, secret) {
  // The cleaning comes some minutes late: the hour decides.
  const found = await env.DB.prepare(OPEN).bind(secret, Date.now() - KEPT).first();
  if (!found) return missing();
  const { host, created } = found;
  const times = { looked: created, erased: created + KEPT };
  const page = pages.result(secret, host, times, factsOf(found.json), found.html);
  return html(200, page, POLICIES.result);
}

async function erase(env, secret) {
  const erased = await env.DB.prepare("DELETE FROM results WHERE id = ?").bind(secret).run();
  if (erased.meta.changes !== 1) return missing();
  return note(200, "This result is gone", "It is erased, and its link opens nothing any more.");
}

// --- small things --------------------------------------------------------------------------------

/** The day in UTC: 2026-12-29. */
function dayOf(time) {
  return new Date(time).toISOString().slice(0, 10);
}

function base64url(bytes) {
  const text = String.fromCharCode(...bytes);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** 32 random bytes: nobody finds the link of a result by trying. */
function newSecret() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

/**
 * An address, as the table of limits keeps it. Without the salt nobody finds the address again,
 * and the day in it makes the same visitor another one tomorrow.
 */
async function hashed(salt, day, who) {
  const bytes = new TextEncoder().encode(`${salt}\n${day}\n${who}`);
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}
