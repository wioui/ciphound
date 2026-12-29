// Puts a piece of the content of a file in its name, and the new name in the pages:
//
//   node web/dev/names.js
//
// A browser keeps these files for a year. So a file that changes needs a new name.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { PUBLIC } from "./assets.js";

/** Images and fonts first: a style sheet names them, and its own name comes after. */
export const FOLDERS = ["fonts", "img", "css", "js"];
/** The text of the licence never changes, and people look for it under this name. */
export const PLAIN = "OFL.txt";
const PAGES = [
  join(PUBLIC, "index.html"),
  new URL("../src/pages.js", import.meta.url).pathname,
  new URL("social.html", import.meta.url).pathname,
];

/** "site.css" and "site.0a1b2c3d.css" are the same file, with this content. */
export function named(name, content) {
  const hash = createHash("sha256").update(content).digest("hex").slice(0, 8);
  return name.replace(/^([\w-]+)(?:\.[0-9a-f]{8})?\.(\w+)$/, `$1.${hash}.$2`);
}

/** Every file that a browser keeps, as [folder, name]. */
export function files() {
  const all = readdirSync(PUBLIC, { withFileTypes: true, recursive: true });
  const kept = all.filter((it) => it.isFile() && it.name !== PLAIN && !it.name.startsWith("."));
  const pairs = kept.map((it) => [it.parentPath.slice(PUBLIC.length + 1), it.name]);
  return pairs.filter(([folder]) => FOLDERS.includes(folder));
}

if (import.meta.main) {
  for (const folder of FOLDERS) {
    // A script can name another one: again until nothing moves.
    for (let moved = true, turn = 0; moved && turn < 10; turn++) {
      moved = false;
      for (const [where, name] of files().filter(([it]) => it === folder)) {
        const path = join(PUBLIC, where, name);
        const next = named(name, readFileSync(path));
        if (next === name) continue;
        moved = true;
        renameSync(path, join(PUBLIC, where, next));
        const texts = files().filter(([, it]) => /\.(css|js)$/.test(it));
        for (const page of [...PAGES, ...texts.map((it) => join(PUBLIC, ...it))]) {
          const before = readFileSync(page, "utf8");
          const after = before.replaceAll(`${where}/${name}`, `${where}/${next}`);
          if (after !== before) writeFileSync(page, after);
        }
        console.log(`${where}/${name} is ${next}`);
      }
    }
  }
}
