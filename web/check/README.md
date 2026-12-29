# One question before the first deploy

**Can a container of Cloudflare connect to a site that is behind Cloudflare?**

A Worker cannot: its sockets are refused for the addresses of Cloudflare, and a large part of the
web is behind them. For a container, the documentation says nothing. The website runs its probe in a
container, so this folder asks the question once, for real, before the rest is deployed.

**The answer on 29 December 2026: yes**, over IPv4 and over IPv6, three times out of three. Each site
that has an address answered, in TLS 1.3. So the probe can run at Cloudflare, and this folder is only
there to ask again.

## What it does

`worker.js` starts one container with the image that Cloudflare gives, `cloudflare/debian-trixie`,
which has Node. In it, a small script opens one TLS connection to three sites behind Cloudflare and
to three that are not, over IPv4 and over IPv6, and closes it. It asks for no page. Then the
container is destroyed.

There is no image to build, so it needs no Docker.

## Run it

It needs the paid plan of Workers, $5 a month: the free plan has no containers.

```sh
cd web/check
bunx wrangler login
bunx wrangler deploy
curl https://ciphound-check.YOUR-SUBDOMAIN.workers.dev/
bunx wrangler delete
bunx wrangler containers list          # then delete it too: it stays, and it can cost
bunx wrangler containers delete ID
```

`wrangler deploy` prints the real address. After a first deploy, Cloudflare needs a few minutes
before a container starts: when the answer is an error, wait and ask again. Each `curl` starts a
container for a few seconds, so ask a few times, not in a loop.

## Read the answer

```json
{
  "answer": [
    "IPv4: yes, it connects to sites behind Cloudflare",
    "IPv6: yes, it connects to sites behind Cloudflare"
  ],
  "lines": [
    {
      "site": "www.cloudflare.com",
      "family": "IPv4",
      "address": "104.16.124.96",
      "cloudflare": true,
      "connected": true,
      "tls": "TLSv1.3",
      "ms": 91
    }
  ]
}
```

`cloudflare` is true when the address is in the ranges that Cloudflare publishes at
<https://www.cloudflare.com/ips/>. `discord.com` and `github.com` have no IPv6 address: their IPv6
lines say `no address`, and they count for nothing.

| `answer` for IPv4 | Meaning | What to do |
|---|---|---|
| `yes` | The probe can run in a container of Cloudflare. | Deploy `web/` as it is. |
| `no` | The container reaches other sites, and not those behind Cloudflare. | The probe runs on another host: see below. |
| `only to some` | Some connections failed. | Read `lines`, and ask again: a network cuts a connection one day. |
| `can't tell` | The container reached no site at all, or the test failed. | Read `lines` and `failed`. Wait a few minutes and ask again. |

The website asks the IPv4 address of a site when it has one. So a `no` or a `can't tell` for IPv6
only means this: a site that has only IPv6 will not answer.

## If the answer is no

The probe then runs on another host that runs containers, such as Google Cloud Run. The code stays
the same. What changes:

1. Build `web/container/Dockerfile` and run the image there, with the variable `PROBE_KEY`: a long
   random secret. On another host anybody can reach the probe, and the key lets only the Worker ask.
2. In `web/`: `bunx wrangler secret put PROBE_KEY` with the same secret, and
   `PROBE_URL = "https://the address of the probe"` under `[vars]` in `wrangler.toml`. The Worker
   uses `PROBE_URL` instead of the container as soon as it is set.
3. Take the container out of `wrangler.toml`: `[[containers]]`, `[containers.images.probe]`,
   `[containers.ssh]`, `[[durable_objects.bindings]]` and `[exports.Probe]`. Take the line
   `export { Probe }` out of `src/worker.js`. A container that never starts costs nothing, but each
   deploy would still build its image.
