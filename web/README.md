# The website of ciphound

Type the name of a site, get the same answer as the program.

```
browser ─► Worker (src/worker.js) ─► the probe (../src/bin/probe.rs) ─► site:443
             │  pages, limits                judge, report
             └─► D1: results, for 24 hours
```

**It is open to everybody**, at <https://ciphound.welvet.co>. The last part of this file says what was not
tried there yet.

| Where | What |
|---|---|
| `public/` | The first page, its styles, its fonts, its images and one script. It works without the script. |
| `src/worker.js` | The routes, the limits, the saved results, and the headers of every response. It asks DNS once, and gives the probe one address. |
| `src/guard.js` | What is accepted: the name of a public site, port 443, public addresses. |
| `src/facts.js` | The three facts at the top of a result, read from the JSON of the program: until when browsers accept the certificate, the key exchange, and what is missing. |
| `src/pages.js` | The other pages: a result, `/about`, the notes. No script, nothing from another site. |
| `src/container.js` | Starts the container of the probe at Cloudflare. |
| `schema.sql` | The three tables. |
| `../src/bin/probe.rs` | The probe. It checks the name and the address again, looks, and returns the report. |
| `container/` | The image of the probe. |
| `check/` | One question to Cloudflare, before the first deploy: can the probe run there? Yes. |
| `dev/`, `test/` | The local server and the tests. Node plays Cloudflare. |

## Run it on this machine

No account, no Wrangler, no Docker. From the root of the repository, in two terminals:

```sh
cargo run --features probe --bin ciphound-probe
node web/dev/serve.js
```

Then open <http://127.0.0.1:8787>. The Worker, the probe and the question to DNS are the real ones.
Node plays the rest: D1 is SQLite in memory, so the results are gone when the server stops, and
`public/` is read from the disk.

- It was run with Node 26. It needs `node:sqlite` and `module.registerHooks`, and no package.
- `PORT` moves the probe (8080) or the website (8787). `PROBE_URL` tells the website where the probe
  is.
- The probe listens on every interface, as a container must. On a network that you do not trust,
  give both commands the same `PROBE_KEY`.

With Wrangler, the Worker runs in the real runtime of Cloudflare, with a D1 that stays. The probe
still runs by itself: `wrangler.toml` turns the container off on this machine. **This was never
run.**

```sh
cd web
cp .dev.vars.example .dev.vars
bunx wrangler d1 execute ciphound --local --file schema.sql
bunx wrangler dev
```

## The first page

`public/index.html` is written by hand. Its facts are not: `test/site.test.js` compares each date and
each link with `rules/`, and the sample with `tests/saved/old.txt`. When a rule changes, this test
says what to write again. The sample leaves out the SSH of `old.example`: the website does not see it.

```sh
node web/dev/draw.js     # draws the images again, the whippet from src/report/whippet.rs
node web/dev/names.js    # after each change in css, js, img or fonts
```

- A browser keeps the files of `css`, `js`, `img` and `fonts` for a year. So each name holds a piece
  of the content, and `names.js` writes the new name in the pages. Then start the local server again.
- The Worker answers before the files, `run_worker_first` in `wrangler.toml`. So the headers of a
  page and of a file come from one place, `POLICIES` in `src/worker.js`: there is no `_headers` file.
- `public/js/home.js` makes the whippet run while a look runs, and makes tabs of the ways to use the
  program. The form is still sent by the browser. Who asked for less motion gets still images.
- The image that a link shows, `social.png`, is a picture of `dev/social.html` in a window of 1280 by
  640, with 64 colours. Take it again by hand when that page changes.
- Never give a file the name of a route: `about.html`, `look`, `r`.
- The fonts are those of rootrex, under the licence in `public/fonts/OFL.txt`.

## Results are private

- **24 hours.** The Worker opens a result until 24 hours after the look, to the second. The cleaning
  runs every ten minutes, and erases the row. A copy for another visitor keeps the hour of the look.
- **The history of D1.** Cloudflare can bring a database back to any minute of the last 30 days, and
  this cannot be turned off. No page reads it, and `/about` says it.
- **Search engines and AI.** `robots.txt` closes `/r/` to all but Google, Bing, Apple and Yandex:
  these forget a page when they read `noindex` on it, and for that they must be able to ask. Every
  crawler that gives its name gets a 403, with the same words for a link that exists or not.
- **The logs.** They would keep the address of each request, with its secret. `wrangler.toml` turns
  them off.
- `no-transform` on each page: without it, Cloudflare can add a script to count visitors, and hide a
  mail address behind another one.

## Tests

```sh
node --test web/test/
cargo test --features probe --bin ciphound-probe
```

They need no network. The tests of the Worker run the real schema and the real questions to the
database, with a fake DNS and a fake probe.

## Settings

| Name | Where | Meaning |
|---|---|---|
| `SALT` | secret | It hides the addresses of visitors. Without it, no look is done. |
| `CONTACT` | `wrangler.toml` | Who to write to, to be left out. `/about` shows it. |
| `LEFT_OUT` | secret | The sites that are never asked, with a space between them. A name covers the names under it, and an address covers every name that leads to it. Kept out of git, because this list would be public. |
| `DAILY_LIMIT` | `wrangler.toml` | Looks for one visitor in a day. 20 when it is not set. A network of IPv6, a /48, has five times that. |
| `PROBE_URL` | `.dev.vars`, or `wrangler.toml` | Where the probe is, when it is not the container. |
| `PROBE_KEY` | secret | The key of a probe that others can reach. The probe gets the same one. |

## Deploy

You need an account at Cloudflare with the paid plan of Workers, $5 a month: the free plan has no
containers. You need Docker running: Wrangler builds the image of the probe on your machine. Take
the newest Wrangler, because the settings of the container are new.

1. Nothing to ask any more: a container can connect to a site behind Cloudflare. It was asked on
   29 December 2026, with [`check/`](check/README.md).
2. Make the database, and put the `database_id` that it prints in `wrangler.toml`. Its data stays in
   the European Union, and this cannot be changed later:

   ```sh
   cd web
   bunx wrangler login
   bunx wrangler d1 create ciphound --jurisdiction eu
   bunx wrangler d1 execute ciphound --remote --file schema.sql
   ```

3. Fill the legal notice of `/about`: `grep -n "TO FILL" src/pages.js` must find nothing.
4. Deploy, then give the secret. Until `SALT` is there, a look answers with an error, and nothing
   is asked or kept. To keep others out at first, make the Access application before: it can wait
   for a name that does not exist yet.

   ```sh
   bun run deploy
   openssl rand -base64 32 | bunx wrangler secret put SALT
   ```

5. Wait a few minutes: after a first deploy, Cloudflare is not ready to start a container at once.
   Then look at a site, and read the logs when it fails:

   ```sh
   bunx wrangler containers list
   bunx wrangler tail
   ```

The first build is slow: it compiles the whole program for `linux/amd64`, and a Mac with an Apple
chip has to play that processor.

**In the dashboard of Cloudflare**, for the zone of the domain. Each of these can break a promise of
the website:

| Setting | Value | Why |
|---|---|---|
| Always Online | off | It gives the most visited addresses to the Internet Archive: also those of the results. |
| Bot Fight Mode | off | It adds a script to the pages, and it can stop a visitor. |
| Web Analytics, automatic setup | off for this name | It adds a script. `no-transform` already stops it. |
| Network Error Logging | off | It asks browsers to write to another address of Cloudflare. |
| Managed `robots.txt` | off | It writes its own lines before ours. |
| Always Use HTTPS | on | Without it, the first visit can send the link of a result in clear. |

And one rate limiting rule: more than 5 requests in 10 seconds from one address to `/look`, blocked.

To be checked at the first deploy, and marked so in `wrangler.toml`: `build_context` and
`[containers.ssh]`. And two numbers in `src/container.js`: the size `lite`, which is 1/16 of a
processor, and the 15 seconds given to a start.

## What 1,000 looks cost

About **$0.15** at the list prices, and **nothing more than the $5 of the plan** for the first 4,200
looks of a month.

This is the dearest case: each look comes alone. The container starts, which takes a few seconds.
The look takes the 20 seconds that the probe allows. Then the container waits one minute before it
sleeps. So one look is 85 seconds of container, and 25 seconds of work. A real look of `example.com`
took less than one second. The container is `lite`: 1/16 vCPU, 256 MiB of memory, 2 GB of disk.

| Part | For 1,000 looks | List price | Cost |
|---|---|---|---|
| Container, memory | 85 s × 0.25 GiB × 1,000 = 21,250 GiB-s | $0.0000025 a GiB-s | $0.053 |
| Container, disk | 85 s × 2 GB × 1,000 = 170,000 GB-s | $0.00000007 a GB-s | $0.012 |
| Container, CPU | at most 25 s × 1/16 vCPU × 1,000 = 1,563 vCPU-s | $0.000020 a vCPU-s | $0.031 |
| Durable Object | at most 25 s × 0.128 GB × 1,000 = 3,200 GB-s | $12.50 a million GB-s | $0.040 |
| Worker | about 3,000 requests, 15,000 ms of CPU | $0.30 a million, $0.02 a million ms | $0.001 |
| D1, writes | about 10,000 rows, with the indexes and the cleaning | $1.00 a million rows | $0.010 |
| D1, storage | 1,000 results of 22 KB, kept a day: 0.0007 GB-month | $0.75 a GB-month | $0.001 |
| Network | less than 0.05 GB out of the container | $0.025 a GB | $0.001 |
| **Total** | | | **$0.15** |

Memory and disk are paid for the time that the container runs. CPU is paid only when it works. The
Durable Object is paid while it handles a request: it sleeps when the container waits. These are
estimates from the price lists: no bill was seen.

**What the plan includes each month:** 25 GiB-hours of memory and 200 GB-hours of disk, which are
both 4,200 looks of 85 seconds. 375 vCPU-minutes, which are 14,400 looks. 400,000 GB-s of Durable
Object, 10 million requests, 50 million rows written, 5 GB. After the first 4,200 looks, 1,000 more
cost about $0.07: the memory and the disk.

**The bill has a ceiling.** There is one container. If it never sleeps for a month, it costs at most
about $4.50 over the plan: $1.40 of memory, $0.31 of disk, and $2.79 of CPU if it never rests.
Looks that come in the same minute share it, so many looks cost less each than a few.

Two things to know:

- Durable Objects are billed by whole units after what the plan includes: the first GB-s too many
  costs $12.50. One Durable Object that never sleeps uses 331,776 GB-s a month, under the 400,000
  included. This holds when the account runs no other Durable Object.
- A result is about 22 KB for `example.com`, and each visitor who asks for a site gets a copy. 5 GB
  hold about 200,000 of them, and a database stops at 10 GB. Each one is gone after a day.

The prices were read on 29 December 2026:

- <https://developers.cloudflare.com/containers/platform/pricing/>
- <https://developers.cloudflare.com/workers/platform/pricing/>
- <https://developers.cloudflare.com/durable-objects/platform/pricing/>
- <https://developers.cloudflare.com/d1/platform/pricing/>

## What is not done

**Tried at Cloudflare**, on 30 December 2026, as a visitor without an account:

- The first page, its styles and its image arrive as they are in `public/`: Cloudflare adds nothing to them.
- A look goes through the real container and the real D1. It took 4 to 7 seconds when the container had to
  start, and less than half a second after.
- A result that is erased is gone at once. No result older than 24 hours was left in the table.
- The sixth request to `/look` in 10 seconds is refused.

**To repair:** Cloudflare still adds the headers `nel` and `report-to`. With them, a browser that cannot open
a page can tell another address of Cloudflare, with the address of the page. The setting is Network Error
Logging, in the table above. This must print nothing:

```sh
curl -sI https://ciphound.welvet.co | grep -i -E '^(nel|report-to)'
```

**Not tried yet:** `wrangler dev`.

**Not there:**

- The telephone number of the publisher, in the legal notice of `/about`.
- A link to the JSON of a result. It is kept in the table, and no page gives it.
- The options of the program: `--profile`, `--all`, `without`. A look uses the defaults.
- A name with other letters than a to z. The visitor has to type its `xn--` form.
- A site with several addresses: the probe looks at one, the first IPv4 address.
- A test against robots. The limits are 20 looks a day for a visitor, one look a day for a site, and
  100 looks a day for one address, whatever the names that lead to it. A large service that gives one
  address to all its sites can reach the last one. A look that fails on our side frees the site: the
  next visitor can ask it again that day.
- A limit for all the visitors together. It would let one person close the website for everybody. The
  bill has a ceiling without it: there is one container.
- A form to be left out. Somebody reads the mail, and writes `LEFT_OUT` again by hand.
- A limit on the size of the database. When it is full, a look fails. A report over 200 KB is not
  kept, so it takes thousands of visitors in one day.

**Tried only in Chrome:** the pages, from 360 to 1440 points wide, with the keyboard and without
JavaScript, the whippet that runs, and the report in its closed frame. Its links open a new tab,
its calendar files download, and no script runs. Safari and Firefox were not tried.
