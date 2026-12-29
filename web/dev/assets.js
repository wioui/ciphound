// The static files of the website, for the tests and for the local server: web/public/ on disk.
//
// Cloudflare gives them to the Worker as env.ASSETS. What it does with a path is played after
// https://developers.cloudflare.com/workers/static-assets/routing/advanced/html-handling/

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { extname, join, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const PUBLIC = fileURLToPath(new URL("../public", import.meta.url));

const TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
};

/** The bytes of a file, or null when there is none. Nothing outside the folder is ever read. */
async function read(name) {
  const path = join(PUBLIC, name);
  if (!path.startsWith(PUBLIC + sep)) return null;
  try {
    return await readFile(path);
  } catch (error) {
    if (["ENOENT", "EISDIR", "ENOTDIR"].includes(error.code)) return null;
    throw error;
  }
}

/** What fetch() gives in a Worker cannot be changed. Without this, only Cloudflare would say it. */
function locked(response) {
  for (const change of ["set", "append", "delete"]) {
    response.headers[change] = () => {
      throw new TypeError("Can't modify immutable headers.");
    };
  }
  return response;
}

export function fakeAssets() {
  return {
    async fetch(asked) {
      const request = new Request(asked);
      if (request.method !== "GET" && request.method !== "HEAD") {
        return locked(new Response(null, { status: 405 }));
      }
      let path;
      try {
        path = decodeURIComponent(new URL(request.url).pathname);
      } catch {
        return locked(new Response(null, { status: 404 }));
      }
      if (path.endsWith(".html") && (await read(path))) {
        const location = path.replace(/(?:(\/)index)?\.html$/, "$1");
        return locked(new Response(null, { status: 307, headers: { location } }));
      }
      const names = path.endsWith("/") ? [`${path}index.html`] : [path, `${path}.html`];
      for (const name of names) {
        const bytes = await read(name);
        if (!bytes) continue;
        const etag = `"${createHash("sha256").update(bytes).digest("hex").slice(0, 32)}"`;
        const headers = {
          "content-type": TYPES[extname(name)] ?? "application/octet-stream",
          "cache-control": "public, max-age=0, must-revalidate",
          etag,
        };
        if (request.headers.get("if-none-match") === etag) {
          return locked(new Response(null, { status: 304, headers }));
        }
        return locked(new Response(request.method === "HEAD" ? null : bytes, { headers }));
      }
      return locked(new Response(null, { status: 404 }));
    },
  };
}
