// The first page says the same as the program: its dates, its links and its sample come from files
// of the repository, and they are compared here.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

import { PUBLIC } from "../dev/assets.js";
import { DRAWINGS, fileOf, svg, whippet } from "../dev/draw.js";
import { files, named } from "../dev/names.js";
import { factsOf } from "../src/facts.js";
import { facts, form } from "../src/pages.js";

const ROOT = new URL("../../", import.meta.url);
const read = (path) => readFileSync(new URL(path, ROOT), "utf8");
const page = read("web/public/index.html");

/** What a visitor reads: no tag, and one space at a time. */
function words(html) {
  const text = html.replace(/<[^>]+>/g, " ").replaceAll("&amp;", "&").replace(/\s+/g, " ");
  return text.replace(/ ([.,:;)?])/g, "$1");
}

/** The part of the page between two texts. */
function part(from, to) {
  const [, after] = page.split(from);
  assert.ok(after?.includes(to), `${from} … ${to}`);
  return after.split(to)[0];
}

const MONTHS =
  "January February March April May June July August September October November December".split(" ");
const long = (day) => `${Number(day.slice(8))} ${MONTHS[day.slice(5, 7) - 1]} ${day.slice(0, 4)}`;

/** The entries of rules/changes.toml. Its form is ours, and simple enough for this. */
function changes() {
  return read("rules/changes.toml").split("[[change]]").slice(1).map((entry) => {
    const value = (name) => entry.match(new RegExp(`^${name} = "?([^"\\n]+)"?$`, "m"))[1];
    return { who: value("who"), when: value("when"), source: value("source"), read: value("read") };
  });
}

/** What stands at each flag of a track. */
const flags = (track) => [...track.matchAll(/<article class="date[^]*?<\/article>/g)].map(([it]) => it);

test("each date of the track is one of the rules, and each one of the rules is there", () => {
  const articles = flags(part('id="next"', 'id="nist"'));
  const days = new Set();
  for (const { who, when, source, read: day } of changes()) {
    const isDay = /^\d/.test(when);
    const article = articles.find((it) =>
      isDay ? it.includes(`<h3><time datetime="${when}">`) : it.includes("The next OpenSSH"),
    );
    assert.ok(article, `${who}, ${when}`);
    if (isDay) assert.ok(article.includes(`>${long(when)}</time></h3>`));
    assert.ok(article.includes(who), who);
    assert.ok(article.includes(`<a href="${source}">`), source);
    assert.ok(article.includes(`read on <time datetime="${day}">${long(day)}</time>`), who);
    days.add(when);
  }
  assert.equal(articles.length, days.size);
});

test("the track of NIST has the dates of its profile, and what each one is about", () => {
  const articles = flags(part('id="nist"', "</section>"));
  const profile = read("rules/profiles/nist.toml").split("[[rule]]").slice(1);
  const days = new Set();
  for (const rule of profile.filter((it) => it.includes('name = "NIST timelines'))) {
    const value = (name) => rule.match(new RegExp(`^${name} = "?([^"\\n]+)"?$`, "m"))?.[1];
    // What has no day and is only deprecated is so since NIST said it. DSA was refused long before.
    if (rule.includes('algorithms = ["DSA"]')) continue;
    const when = value("after") ?? "2026-12-30";
    const article = articles.find((it) => it.includes(`<time datetime="${when}">${long(when)}</time></h3>`));
    assert.ok(article, when);
    assert.ok(article.includes(value("after") ? "<h3>After " : "<h3>Since "), when);
    assert.match(words(article), value("name").includes("deprecated") ? /are deprecated/ : /disallow/);
    assert.ok(article.includes(`<a href="${value("source")}">`), when);
    assert.ok(article.includes(`read on <time datetime="${value("read")}">`), when);
    // "all of them" is every one that a flag before it names.
    const named = words(article).match(/\b(?:P-256|P-384|P-521|Ed25519|RSA)\b/g) ?? [];
    for (const name of named) assert.ok(rule.includes(`"${name}"`), `${when}: ${name}`);
    assert.ok(named.length > 1 || article.includes("all of them"), when);
    days.add(when);
  }
  assert.equal(articles.length, 4);
  assert.equal(days.size, 4);
});

test("each link to a part of the page leads to one", () => {
  for (const [, id] of page.matchAll(/href="#([\w-]+)"/g)) assert.ok(page.includes(` id="${id}"`), id);
});

test("each link to another site is a source of the rules", () => {
  const folders = ["rules", "rules/products", "rules/profiles"];
  const names = folders.flatMap((folder) =>
    readdirSync(new URL(folder, ROOT)).map((name) => `${folder}/${name}`),
  );
  const rules = names.filter((name) => name.endsWith(".toml")).map(read).join("\n");
  const links = [...page.matchAll(/<a href="(https?:[^"]+)"/g)].map(([, link]) => link);
  assert.ok(links.length > 10);
  for (const link of links) {
    // Our own site and our own repository prove nothing: they only say who made this and where it is.
    if (link === "https://welvet.co" || link.startsWith("https://github.com/wioui/ciphound/")) continue;
    assert.ok(rules.includes(`source = "${link}"`), link);
  }
  // Each day that the page writes is a day of the rules, or the one of the comparison.
  const compared = page.match(/checked-title[^]*?<time datetime="([^"]+)">/)[1];
  assert.ok(read("docs/accuracy.md").replaceAll("\n", " ").includes(long(compared)));
  for (const [, day, text] of page.matchAll(/<time datetime="([^"]+)">([^<]+)</g)) {
    assert.ok(rules.includes(` = ${day}`) || day === compared, day);
    assert.equal(text, long(day));
  }
});

test("the counts of the comparison are the ones of docs/accuracy.md", () => {
  const text = read("docs/accuracy.md");
  // The numbers of each line of a table, by the name of the line.
  const lines = [...text.matchAll(/^\| (.+?) \|((?: \**\d+\** \|)+)$/gm)].map(([, name, cells]) => [
    name.replaceAll("*", ""),
    cells.match(/\d+/g).map(Number),
  ]);
  const lists = lines.filter(([, counts]) => counts.length === 3);
  const kinds = lines.filter(([name, counts]) => counts.length === 6 && name !== "All");
  assert.deepEqual([lists.length, kinds.length], [2, 20]);
  const sum = (some, at) => some.reduce((total, [, counts]) => total + counts[at], 0);
  const [known, bad] = lists.map(([, counts]) => counts);
  const all = [0, 1, 2, 3, 4, 5].map((at) => sum(kinds, at));
  assert.deepEqual([...known, ...bad], all);
  assert.deepEqual(lines.find(([name]) => name === "All")[1], all);

  const shown = words(part('id="checked"', "</section>"));
  for (const [name, [same, doubt, other]] of lists) {
    const counts = `${same} answers are the same, ${doubt} are in doubt, ${other} are different.`;
    assert.ok(shown.includes(`${name} ${counts}`), `${name} ${counts}`);
  }
  const servers = lists.map(([name]) => Number(name.split(" ")[0]));
  assert.ok(shown.includes(`we asked ${servers[0] + servers[1]} servers`));
  assert.ok(text.includes(`We asked ${servers[0] + servers[1]} servers`));
  const ssh = sum(kinds.filter(([name]) => name.startsWith("SSH")), 0);
  assert.ok(shown.includes(`${ssh} of the answers of the known servers are about SSH`));
  assert.ok(text.includes(`SSH, ${ssh} of the\n${known[0]}`));
  // As many reasons as there are differences.
  const reasons = text.split(/## The \w+ differences\n/)[1].split("\n## ")[0];
  assert.equal(reasons.match(/^\d\. /gm).length, known[2] + bad[2]);
});

test("the sample is what the program says of old.example, on port 443", () => {
  const saved = read("tests/saved/old.txt");
  const report = JSON.parse(saved.slice(saved.indexOf("--json\n") + 7));
  const fixes = report.fixes.filter((fix) => fix.where === "old.example:443");
  const sample = words(part('id="sample">', "<figcaption>"));
  const says = (text) => assert.ok(sample.includes(text), text);

  says(`${report.target} Looked on ${long(report.date)}`);
  says(`${fixes.length} changes to make`);
  assert.equal(page.match(/<li>\s*<p class="title">/g).length, fixes.length);
  const states = { weak: "weak today", readable_later: "readable later" };
  for (const { state, title, risk } of fixes) says(`${states[state]}: ${title} ${risk}`);
  const [first] = fixes;
  says(`Change ${first.change.say}: ${first.change.lines[0]} Undo ${first.undo} Why`);
  assert.ok(part('id="sample">', "<figcaption>").includes(`<a href="${first.source}">`));

  // The three facts are the ones that a result shows, for the same report.
  const summary = { ...report.summary, changes: fixes.length };
  const shown = words(facts(factsOf(JSON.stringify({ ...report, summary, fixes }))));
  says(shown.replaceAll("&#39;", "'").trim());

  const { uses, not_read } = report.ports.find((port) => port.service === "TLS");
  const chosen = uses.filter((use) => use.standing === "chosen");
  const exchange = chosen.find((use) => use.role === "key exchange");
  assert.ok(not_read.some((it) => it.what === "post-quantum"));
  assert.equal(exchange.post_quantum, false);
  says(`Key exchange not post-quantum ${exchange.algorithm} (chosen).`);
  const key = chosen.find((use) => use.role === "signature");
  assert.equal(key.post_quantum, false);
  assert.equal(key.state, "weak");
  says(`Certificate weak today ${key.algorithm} and SHA-1`);
});

test("the first page keeps the promises of the project", () => {
  // Words that ciphound never prints. "safe" is the risk of a change, never an algorithm.
  const text = words(page.replaceAll("<i>safe</i>", "")).toLowerCase();
  for (const word of ["safe", "compliant", "certified", "grade", "score"]) {
    assert.ok(!new RegExp(`\\b${word}\\b`).test(text), word);
  }
  // The program is out: the page sends to the release page, and to how to check what it holds.
  assert.ok(page.includes('href="https://github.com/wioui/ciphound/releases/latest"'));
  assert.ok(page.includes('href="https://github.com/wioui/ciphound/blob/main/docs/ci.md#any-other-ci"'));
  // The policy refuses what is written inside the page, and what another site would give.
  assert.ok(!/<style|\sstyle=|\son\w+=|<script(?![^>]*\ssrc="\/js\/)/.test(page));
  for (const [, link] of page.matchAll(/<(?:link|img|script)[^>]*?\s(?:href|src)="([^"]+)"/g)) {
    assert.ok(link.startsWith("/") || link === "https://ciphound.welvet.co/", link);
  }
  // The image that a link to the page shows.
  const [, image] = page.match(/og:image" content="https:\/\/ciphound\.welvet\.co(\/img\/[^"]+)"/);
  assert.deepEqual([...readFileSync(PUBLIC + image).subarray(16, 24)], [0, 0, 5, 0, 0, 0, 2, 128]);
  // It works without JavaScript.
  assert.match(page, /<form class="search" method="post" action="\/look">/);
  assert.match(page, /<input id="host" name="host" type="text" inputmode="url"[^>]* required /);
});

test("a page that says no has the form of the first page", () => {
  const tags = (html) => html.match(/<(?:form|input|button)[^>]*>/g);
  assert.deepEqual(tags(part("<div class=\"start\">", "</header>")), tags(form()));
});

test("while a look runs, the page says how long the website waits", () => {
  const script = read(`web/public/js/${files().find(([folder]) => folder === "js")[1]}`);
  const [, seconds] = script.match(/const SECONDS = (\d+);/);
  assert.ok(read("web/src/worker.js").includes(`const PATIENCE = ${seconds} * 1000;`));
  assert.match(page, /<p class="wait" id="wait" role="status"><\/p>/);
  // The visitor's words go in the page as text, and nothing goes to another place.
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|fetch\(|import\(/.test(script));
});

test("a file has a piece of its content in its name, and each name leads to a file", () => {
  const all = files();
  assert.ok(all.length > 8);
  for (const [folder, name] of all) {
    const content = readFileSync(`${PUBLIC}/${folder}/${name}`);
    assert.equal(name, named(name, content), "run: node web/dev/names.js");
  }
  const known = new Set([...all.map((it) => it.join("/")), "fonts/OFL.txt"]);
  const texts = all.filter(([, name]) => /\.(css|js)$/.test(name));
  for (const path of [
    "web/public/index.html",
    "web/src/pages.js",
    "web/dev/social.html",
    ...texts.map((it) => `web/public/${it.join("/")}`),
  ]) {
    for (const [, name] of read(path).matchAll(/\/((?:css|js|fonts|img)\/[\w.-]+)/g)) {
      assert.ok(known.has(name), `${path}: ${name}`);
    }
  }
});

test("the whippet of the website is the one of the program", () => {
  assert.deepEqual([whippet().length, whippet()[0].length], [16, 22]);
  for (const [name, rows] of Object.entries(DRAWINGS)) {
    assert.equal(readFileSync(fileOf(name), "utf8"), svg(rows()), `${name}: node web/dev/draw.js`);
  }
});

test("the settings of Cloudflare keep the links of the results out of its logs", () => {
  const settings = read("web/wrangler.toml");
  assert.match(settings, /\[observability\]\nenabled = false/);
  for (const name of ["workers_dev", "preview_urls"]) {
    assert.ok(settings.includes(`\n${name} = false\n`), name);
  }
  // This file is public: it never says who asked to be left out.
  assert.ok(!/^\s*LEFT_OUT\s*=/m.test(settings));
});

test("no file has the name of a page of the Worker", () => {
  const names = readdirSync(PUBLIC).filter((name) => !name.startsWith("."));
  assert.deepEqual(names.sort(), ["css", "fonts", "img", "index.html", "js"]);
});
