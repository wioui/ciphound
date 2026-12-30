# Commands

```
ciphound [PLACE] [options]
```

| Command | What it answers |
|---|---|
| [`ciphound`](#this-machine) | What do the tools and services of this machine really use? |
| [`ciphound example.com`](#a-server) | What does this server use, and what stops working next? |
| [`ciphound ./code`](#a-folder) | What do the files of these projects use? |
| [`ciphound cbom.json`](#a-cbom) | The same, from the CBOM of another tool. |
| [`ciphound without p-256 example.com`](#without-an-algorithm) | What stops working without it? |
| [`ciphound lock`](#lock) | Writes `cbom.lock`, the cryptography of a project. |

One place for each run. A word is a file or a folder when one exists with this name, and a server if
not. `./example.com` is always the folder. ciphound keeps nothing between two runs: each one looks
again.

The names in the examples are invented. The screens are those of our tests, in
[tests/saved](../tests/saved).

## This machine

```sh
ciphound
```

ciphound starts `ssh`, `git`, `curl`, `python3`, `node` and `openssl` against a port of
`127.0.0.1`, and reads what they offer. Then it asks the ports that listen on this machine, like a
server. Nothing leaves the machine. [machine.md](machine.md) says all that it does, and what it
never does.

## A server

```sh
ciphound example.com            # its site, on port 443, and its SSH, on port 22
ciphound example.com:8443       # this port only
ciphound '[2001:db8::1]:22'     # an IPv6 address needs brackets
```

```
$ ciphound p256.example

  p256.example                                                        1 change

  1  stops on 15 March 2027: Chrome, Edge, Firefox and Apple refuse the   safe
     P-256 key of its authority IT1
     Change   Make a new one, from an authority whose keys are P-384 or RSA,
              and not from IT1, of Invented Trust. With certbot, ask for an
              RSA key, with the name that "certbot certificates" shows:
                certbot renew --cert-name NAME --key-type rsa --force-renewal
     Or       acme.sh and Caddy: --all
     Undo     Keep the old certificate and its key until the check is good
     Check    ciphound p256.example

  Uses          TLS 1.3 with X25519MLKEM768
  15 Mar 2027   New certificates last 100 days at most. This one lasts 192
                days. Make its renewal automatic
  20 Jun 2027   The certificate ends

  Everything: --all. Rules of 29 December 2026
```

- Port 22 is asked for SSH, the others for TLS. An answer that starts with `SSH-` is an SSH server,
  on any port.
- The address of a page works too: `ciphound https://example.com/page` asks `example.com`.
- A name with other letters than ASCII is given in its `xn--` form.
- ciphound sends what a browser or an SSH client sends before the login: a few connections for
  TLS, one for SSH. [ARCHITECTURE.md](../ARCHITECTURE.md#look-at-a-server) lists each question.
- 5 seconds for a connection, 15 for a server. When port 22 was not asked for, it gets 2 seconds:
  it is often closed.
- Behind a CDN, the answer is the CDN's. The screen says it: "This is Cloudflare's answer, not
  your server's".

A server that does not answer at all is an error, with the exit code 2:

```
$ ciphound nothing.example
ciphound: nothing.example does not answer. port 443: nothing listens there, port 22: nothing listens there
  Check the name, or give another port: ciphound nothing.example:8443
```

## A folder

```sh
ciphound ./code
ciphound deploy/nginx.conf      # one file
ciphound /etc/ssh/sshd_config   # on a server: the settings of SSH
ciphound /etc/nginx             # and those of nginx
```

ciphound reads settings, certificates and code. Recent software chooses post-quantum by itself:
what holds it back is often one old line of a setting.

| Files | What is read |
|---|---|
| nginx, Apache, HAProxy, Caddy, Traefik, Envoy | The versions of TLS, the groups and the ciphers. |
| Kubernetes | The TLS of an nginx Ingress, the keys of cert-manager. |
| `sshd_config`, `ssh_config`, `.ssh/config` | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `Ciphers`, `MACs`. |
| `openssl.cnf`, `java.security` | The versions of TLS, the groups, the ciphers. |
| Terraform (`.tf`) | The TLS policy of a load balancer, the lowest version of a service. |
| Certificates (`.pem`, `.crt`, `.cer`), SSH public keys (`.pub`) | Type, size, signature, end. Never a private key. |
| Python, JavaScript, TypeScript, Go. **Experimental** | Only clear settings: the lowest version, a list of groups or ciphers, a check that is turned off, the type and size of a key, the algorithm of a token. |

This is the first screen for the project of our tests, [tests/project](../tests/project):

```
$ ciphound tests/project

  tests/project                                         38 changes, 1 not read

  1  weak today: TLS 1.0 is still accepted                             test it
     Where    app/client.py:9
     Change   Let Python choose the version: write this constant instead:
                ssl.PROTOCOL_TLS_CLIENT
     Undo     Put the old line back
     Check    ciphound tests/project

  Read          18 files: 5 of code, 1 certificate, 1 of Caddy and 11 of other
                kinds
  26 Dec 2036   The certificate ends

  Can't tell    app/tokens.py:6: the value is not on this line

  +37 more changes: --all. Rules of 29 December 2026
```

- The first line counts the changes, and what could not be read. `nothing to change` is only there when
  both are zero.
- Each change names its file and its line. In a file of settings, it gives the new line when it
  knows it, and the commands to run after.
- A name in a comment or in a text is nothing: the code is parsed, and only a call or a setting
  counts.
- A value that a variable fills in is `can't tell`, with the line to look at.
- MD5 or SHA-1 in code is `can't tell` too. It is weak for a signature or a password, and not for
  a cache key: nothing in the code says which.
- These folders are not read: `.git`, `node_modules`, `vendor`, `third_party`, `target`, `dist`,
  `build`, `.venv`, `venv`, `__pycache__`, `.terraform`, `.tox`. A link is not followed.
- A file larger than 1 MB is not read. A walk stops after 20,000 files and folders, and does not go
  deeper than 24 folders. What was left out is counted as not read.
- Below the folder that you name, tests are skipped: their weak settings are there on purpose. These are
  the folders `tests`, `test`, `__tests__`, `spec` and `testdata`, and the files `test_*.py`,
  `*_test.go`, `*.test.ts`, `*.spec.ts` and the same for JavaScript. The line `Skipped` counts them. To
  read them, name the folder: `ciphound ./code/tests`.
- What is found in code is experimental: check the line before you change it.
- Java, Kotlin, Scala, C#, Ruby, PHP, C, C++, Rust and Swift are not read. When a folder holds some,
  the answer is `can't tell`, with their number.
- A Dockerfile is not read yet.

One file of a kind that ciphound does not read is an error, and not an empty answer:

```
$ ciphound Cargo.lock
ciphound: Cargo.lock is not a kind of file that ciphound reads
  It reads the settings of servers, certificates, code and CBOMs.
```

## A CBOM

```sh
ciphound cbom.json
```

ciphound reads CycloneDX 1.6 and 1.7 in JSON, from CBOMkit, cdxgen, Trivy and others. Each entry
becomes a use, then the same rules give the states and the dates. An entry that ciphound does not
know is `can't tell`. More in [cbom.md](cbom.md).

## Without an algorithm

```sh
ciphound without p-256 example.com      # a server
ciphound without rsa ./code             # a folder, or a CBOM
ciphound without diffie-hellman         # this machine
```

ciphound tries the future today. For each place, the answer is `still works`, with the name of
what is left, `stops`, or `can't tell`. The first line says the worst of them.

```
$ ciphound without RSA tests/project

  tests/project without RSA                                              stops

  stops         app/tokens.py:10            it names nothing else
  stops         certs/shop.example.crt:1    it names nothing else
  stops         cmd/proxy/main.go:15        it names nothing else
  stops         deploy/k8s/ingress.yaml:16  it names nothing else
  stops         deploy/traefik.yml:5        it names nothing else
  stops         keys/deploy.pub:1           it names nothing else
  stops         web/session.ts:5            it names nothing else
  can't tell    tests/project               1 file or entry was not read
  still works   deploy/apache/ssl.conf:6    with ECDH
  still works   deploy/envoy.yaml:11        with ECDH
  still works   deploy/haproxy.cfg:2        with ECDH
  still works   deploy/nginx.conf:12        with ECDH
  still works   deploy/openssl.cnf:11       with ECDH
  still works   deploy/sshd_config:5        with Ed25519

  Rules of 29 December 2026
```

| Place | How it is tried |
|---|---|
| TLS server | One more question, with every group except this one, and a look at the chain of certificates. When the key of its certificate is the one that you name, ciphound asks as a visitor who cannot read it: a server can hold two certificates. |
| SSH server | What is left in its lists, among what the `ssh` of today offers. |
| Tools of this machine | What is left in their lists. |
| Folder, CBOM | The lines and the entries that name nothing else. |

- The name is one that the rules know, or one of its other names: `p-256`, `secp256r1`, `rsa`,
  `x25519`, `diffie-hellman`.
- A family counts for all its sizes: `rsa` is every RSA key. With `rsa-2048`, a place that does not
  say the size is `can't tell`.
- With `--fail-on`, the exit code is 1 when something stops.

## lock

```sh
ciphound lock               # writes cbom.lock in this folder
ciphound lock ./code        # in this one
ciphound lock --check       # exit code 1 for a use that is not in it, or that nobody could read
```

`cbom.lock` is the list of the cryptography that the files of a project use. It goes in git, so
that a pull request that changes the cryptography shows it. [ci.md](ci.md) says how to use it.

## Options

| Option | What it does |
|---|---|
| `--all` | Shows every change and every use, with the proof. Without it, the first screen is short. |
| `--json` | Prints JSON instead. See [json.md](json.md). |
| `--html` | Prints one HTML file that loads nothing. See [cbom.md](cbom.md#the-html-report). |
| `--cbom` | Prints a CBOM, CycloneDX 1.7. `--cbom=1.6` for the older one. See [cbom.md](cbom.md). |
| `--profile eu`, `nist`, `cnsa2` | Says what does not match these rules. See [cbom.md](cbom.md#profiles). |
| `--fail-on LEVEL` | Exits with 1 for `weak`, `stops`, `readable-later` or `any`. |
| `-o FILE` | Writes the answer in this file, and not on the screen. |
| `--check` | With `lock`: fails when `cbom.lock` does not say it all, or when something could not be read. |
| `--version` | Shows the version. |
| `-h`, `--help` | Shows the help. |

One format for each run: `--json` wins, then `--cbom`, then `--html`.

`lock` only prints text on the screen: the format options and `-o` change nothing there. `without`
has text and `--json`: `--html`, `--cbom`, `--all` and `--profile` change nothing there.

`--fail-on` reads from the worst. Each value also fails for the ones before it:

| Value | The exit code is 1 when something is |
|---|---|
| `weak` | weak today |
| `stops` | weak today, or stops |
| `readable-later` | one of these, or readable later |
| `any` | one of these, to plan or can't tell. Also when something that counts was not read. |

A certificate that ended is weak today, and one that ends soon stops: both count here.

The key exchange RSA and the old Diffie-Hellman, where only old clients still use them, are
[readable later](words.md#readable-later): `weak` and `stops` do not fail for them.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | ciphound looked, whatever the answer. |
| 1 | `--fail-on` or `lock --check` found something. |
| 2 | An error: a wrong option, a server that does not answer at all, a file that cannot be read. |

An error goes to stderr, with what to do next. The answer goes to stdout.

## Colours

ciphound follows [`NO_COLOR`](https://no-color.org). `FORCE_COLOR=1` keeps the colours in a file
or in the log of a CI job.
