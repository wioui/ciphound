# The website of ciphound

Type the name of a site, get the same answer as the program.

```
browser ─► Worker (src/worker.js) ─► the probe (../src/bin/probe.rs) ─► site:443
             │  pages, limits                judge, report
             └─► D1: results, for 30 days
```

**It was never deployed.** It runs on this machine, with a real look at a real site. The parts that
only Cloudflare can run are written after its documentation of 29 December 2026: the last part of
this file says which ones.

| Where | What |
|---|---|
| `src/worker.js` | The pages, the limits, the saved results. It asks DNS once, and gives the probe one address. |
| `src/guard.js` | What is accepted: the name of a public site, port 443, public addresses. |
| `src/pages.js` | The HTML. No script, nothing from another site. |
| `src/container.js` | Starts the container of the probe at Cloudflare. |
| `schema.sql` | The three tables. |
| `../src/bin/probe.rs` | The probe. It checks the name and the address again, looks, and returns the report. |
| `container/` | The image of the probe. |
| `check/` | One question to ask Cloudflare before the first deploy. |
| `dev/`, `test/` | The local server and the tests. Node plays Cloudflare. |

## Run it on this machine

No account, no Wrangler, no Docker. From the root of the repository, in two terminals:

```sh
cargo run --features probe --bin ciphound-probe
node web/dev/serve.js
```

Then open <http://127.0.0.1:8787>. The Worker, the probe and the question to DNS are the real ones.
Node plays the rest: D1 is SQLite in memory, so the results are gone when the server stops.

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
npx wrangler d1 execute ciphound --local --file schema.sql
npx wrangler dev
```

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
| `LEFT_OUT` | `wrangler.toml` | The sites that are never asked, with a space between them. A name covers the names under it. |
| `DAILY_LIMIT` | `wrangler.toml` | Looks for one visitor in a day. 20 when it is not set. |
| `PROBE_URL` | `.dev.vars`, or `wrangler.toml` | Where the probe is, when it is not the container. |
| `PROBE_KEY` | secret | The key of a probe that others can reach. The probe gets the same one. |

## Deploy

Nothing here was run. Each command is the one of the documentation.

You need an account at Cloudflare with the paid plan of Workers, $5 a month: the free plan has no
containers. You need Docker running: Wrangler builds the image of the probe on your machine. Take
the newest Wrangler, because the settings of the container are new.

1. Ask the question of [`check/`](check/README.md). Its answer says if the probe can run at
   Cloudflare at all.
2. Make the database, and put the `database_id` that it prints in `wrangler.toml`:

   ```sh
   cd web
   npx wrangler login
   npx wrangler d1 create ciphound
   npx wrangler d1 execute ciphound --remote --file schema.sql
   ```

3. Write `CONTACT` in `wrangler.toml`.
4. Deploy, then give the secret. Until `SALT` is there, a look answers with an error, and nothing
   is asked or kept.

   ```sh
   npx wrangler deploy
   openssl rand -base64 32 | npx wrangler secret put SALT
   ```

5. Wait a few minutes: after a first deploy, Cloudflare is not ready to start a container at once.
   Then look at a site, and read the logs when it fails:

   ```sh
   npx wrangler containers list
   npx wrangler tail
   ```

The first build is slow: it compiles the whole program for `linux/amd64`, and a Mac with an Apple
chip has to play that processor.

To be checked at the first deploy, and marked so in `wrangler.toml`: `build_context` and
`[containers.ssh]`. And two numbers in `src/container.js`: the size `lite`, which is 1/16 of a
processor, and the 15 seconds given to a start.

## What 1,000 looks cost

About **$0.17** at the list prices, and **nothing more than the $5 of the plan** for the first 4,200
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
| D1, storage | 1,000 results of 22 KB, kept a month: 0.022 GB | $0.75 a GB-month | $0.017 |
| Network | less than 0.05 GB out of the container | $0.025 a GB | $0.001 |
| **Total** | | | **$0.17** |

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
  hold about 200,000 of them, and a database stops at 10 GB.

The prices were read on 29 December 2026:

- <https://developers.cloudflare.com/containers/platform/pricing/>
- <https://developers.cloudflare.com/workers/platform/pricing/>
- <https://developers.cloudflare.com/durable-objects/platform/pricing/>
- <https://developers.cloudflare.com/d1/platform/pricing/>

## What is not done

**Written and never run**, because only Cloudflare can run them:

- `wrangler.toml` and `check/wrangler.toml`. A TOML reader accepts them. Wrangler never read them.
- `src/container.js`. Its logic was tried with a fake container. The real calls were not.
- `container/Dockerfile`. The image was never built.
- `check/worker.js`. The script that it runs in the container was run on a Mac. The rest was not.
- The Worker under `wrangler dev`, and with the real D1.

**Not known:** if a container of Cloudflare can connect to a site behind Cloudflare. `check/` asks.
If it cannot, the probe runs on another host, and `check/README.md` says what changes.

**Not there:**

- A link to the JSON of a result. It is kept in the table, and no page gives it.
- The options of the program: `--profile`, `--all`, `without`. A look uses the defaults.
- A name with other letters than a to z. The visitor has to type its `xn--` form.
- A site with several addresses: the probe looks at one, the first IPv4 address.
- A test against robots. The only limits are 20 looks a day for a visitor, and one look a day for a
  site. `a.example.com` and `b.example.com` are two sites. A look that fails on our side frees the
  site: the next visitor can ask it again that day.
- A form to be left out. `LEFT_OUT` is a line of `wrangler.toml`, and a change needs a deploy.
- A limit on the size of the database. When it is full, a look fails.
- A custom domain. Until one is set, the address is the `workers.dev` one.

**Tried only in Chrome:** the pages, and the report in its closed frame. Its links open a new tab,
its calendar files download, and no script runs. Safari and Firefox were not tried.
