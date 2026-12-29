# Architecture

Today the program looks at one server. What is marked *later* is the design of the next steps.

## The flow

```
 a server ─────┐
 this machine ─┤
 a folder ─────┼─►  look  ─►  uses  ─►  judge  ─►  answers  ─►  report
 a CBOM ───────┘               │           ▲
                            memory       rules
```

| Part | What it does |
|---|---|
| **look** | Reads a place and returns facts, the *uses*. It never says if they are good. |
| **rules** | Data files: the names, what is weak, what stops and when, who said it, how to fix it. |
| **judge** | Joins both. Same uses, same rules, same day: same answers. It reads nothing else. |
| **memory** | The last uses of each place, on this machine. A new rule applies to them without a new look. |
| **report** | The screen, JSON, HTML, the CBOM and `cbom.lock`. |

Facts and judgement are apart: a rule can change tomorrow, what was seen cannot.

## Folders

```
src/
  main.rs  cli.rs            the command line
  model.rs                   the objects below
  look/
    server.rs                a host: chooses TLS or SSH, and turns the answers into uses
    tls.rs  ssh.rs           the questions, and how to read the answers
    certificate.rs           a chain: its keys, its signatures, its authorities
    names.rs  bytes.rs       the names of TLS and SSH, and a reader of bytes
    machine.rs               later: the tools, services and packages of this machine
    files/                   later: one file per format: nginx, ssh, openssl, terraform...
    bom.rs                   later: the CBOM of another tool
  rules.rs  judge.rs  fix.rs
  memory.rs                  later
  report/                    terminal, data (JSON), whippet. Later: html, cyclonedx, lock
  clean.rs  console.rs  errors.rs  net.rs  shell.rs
  bin/probe.rs               later: the check of a server, for the website
rules/                       the data. build.rs refuses a rule without its source
tests/                       saved screens, saved answers of servers, and the programs to repair
web/                         later: the website
docs/   skills/ciphound/     later: documentation, and a skill for coding agents
```

## Objects

```rust
/// One use of cryptography, as it was seen.
struct Use {
    algorithm: String,  // P-256, X25519MLKEM768, RSA-2048, TLS 1.0
    written: String,    // the name where it was seen: ecdh-sha2-nistp256
    role: Role,         // key exchange, signature, authority, encryption, hash, protocol
    place: Place,       // host, port, address. Later: file and line, tool, entry of a CBOM
    standing: Standing, // chosen, offered. Later: written in a file, only present
    certificate: Option<Certificate>, // the one that holds this key or this signature
}

/// What could not be read, and what to do about it.
struct NotRead { place: Place, what: Subject, reason: String, next: String }

/// A use, and what the rules say about it.
struct Answer { found: Use, state: State, why: String, changes: Vec<Change>, source: Option<Source> }

enum State { Weak, Stops, ReadableLater, Plan, CantTell, Fine }

/// Something will be refused, and somebody said it.
struct Change { who: String, when: When, source: Source }

enum When { Day(Date), NextRelease }

/// What to do. `holder` is who can do it, when it is not you.
struct Fix { kind: Kind, risk: Risk, holder: Option<String>, change: Steps, undo: String }

enum Kind { ChangeLine, Upgrade, Renew, Wait }
```

**Chosen or offered?** A server that offers post-quantum may still choose P-256: only what is chosen
counts. For what is weak today, offered is enough: "still accepts TLS 1.0".

**The fix depends on what is known.** It never invents a line.

| What ciphound knows | What it gives |
|---|---|
| The file and the line (*later*) | The new line, the undo, the check |
| The product and its version, from a package or an SSH greeting | The change for this version |
| The provider, from its name or its address | The setting of this provider |
| Only the answer of a site | What has to change, with the line for nginx. `--all` adds the other products |

**One change for many places.** Fixes that are the same change are joined, as in rootrex. The order:
a certificate that ended or ends in three weeks, because it closes the site, then weak today, then the
nearest date. *Later*, the answer to `ciphound p-256` is short too: "47 places, 5 changes, 6 wait for
someone else".

## Rules

TOML files in `rules/`, built into the program.

```toml
# rules/algorithms.toml
[[algorithm]]
name = "P-256"
also = ["p256", "prime256v1", "secp256r1", "nistp256"]
falls_to_quantum = true
source = "https://csrc.nist.gov/pubs/ir/8547/final"
read = 2026-12-29

# rules/changes.toml
[[change]]
who = "Chrome"
when = 2027-03-15
stops = { algorithm = "P-256", role = "authority", only = "public" }
source = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
read = 2026-12-29

# rules/products/web.toml
[[product.fix]]
topics = ["versions"]
where = "in the http block of nginx.conf, instead of each ssl_protocols line"
lines = ["ssl_protocols TLSv1.2 TLSv1.3;"]
then = ["nginx -t", "nginx -s reload"]
source = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols"
read = 2026-12-29
```

| Folder or file | Content |
|---|---|
| `algorithms.toml` | Names, other names, what a quantum computer breaks, what is weak today, what has to change one day. |
| `changes.toml` | What stops, when, who said it. |
| `products/` | OpenSSH, OpenSSL, nginx, Cloudflare, AWS and others: how to recognise them, and the fixes, by version. |
| `profiles/` | *Later*: what NIST, the EU and CNSA 2.0 accept, and until when. |

- A rule without `source` and `read` does not build.
- CI warns about a rule that nobody has read again for 90 days.
- Each change is made on the real program: see [Tests](#tests).
- What one site supports is never a rule. It changes in days: ask again.

**Dates move faster than releases.** Each report ends with the day of its rules. *Later*, when
ciphound looks at a server, it also downloads a newer `changes.toml` from its website, at most once a
day. The other commands never use the network.

A stolen website must not put a command on a screen. So this file holds names, dates and links, never
a sentence: the program writes it. A link is shown only when its site is already in the built-in
rules. Fixes hold commands, and only come with the program.

**Profiles** (*later*) answer "what does not match these rules?". The answer names the rule and its
date: "does not match NIST IR 8547 after 2030". It never says that a company is compliant: a program
sees only a part of it.

## Look at a server

Without a port, ciphound asks 443 and 22 at the same time: the site and its SSH. Port 22 is often
closed, so it gets two seconds. `example.com:8443` asks this port only.

Port 22 is asked for SSH, the others for TLS. An answer that starts with `SSH-` is an SSH server, and
ciphound asks it again as one: `ssh.github.com` is SSH on port 443.

### TLS

Question 1 uses a TLS library. For the others, ciphound writes the first message itself, the
ClientHello: a library refuses to offer what is old, so it cannot find out that a server still
accepts it.

| # | What it sends | What it learns |
|---|---|---|
| 1 | What a modern client sends, with a full handshake | The version, key exchange and certificate that a visitor gets |
| 2 | TLS 1.3, post-quantum groups only | Can it do post-quantum? Only when 1 got TLS 1.3 without it |
| 3 | TLS 1.3, the older groups only | The control for 2: does it accept this way of asking? |
| 4 | TLS 1.2, usual suites, the best first | Is TLS 1.2 open? What does it prefer? |
| 5 | TLS 1.2, weak suites only | RC4, 3DES, NULL, export, anonymous |
| 6, 7 | TLS 1.1, then 1.0, with a certificate and encryption | Old versions |

Questions 2 and 3 need no cryptography. The list of keys (`key_share`) is empty, so the server must
name the group that it wants in a HelloRetryRequest. On 12 large sites, 10 gave a clear answer, in
less than 100 ms for each question. The two others reset the connection.

| Answer to 2 | Meaning |
|---|---|
| HelloRetryRequest with a group | The server would use this group |
| Alert 40 or 47 | No, when question 3 got its group, or when question 1 got a clear no too. If not: can't tell |
| Alert 70 | No TLS 1.3, so no post-quantum |
| Reset, silence, time out, another alert | **Can't tell.** Never "no" |

- Question 1 says what a visitor gets. The others say what the server still accepts, and choose the
  fix. An old server can refuse question 1: then the others decide.
- When question 1 got TLS 1.2, the server has no TLS 1.3, so no post-quantum.
- Any network cuts a connection one day. A question that is cut is asked once more, and a second cut
  is a doubt.
- When question 1 is cut, it is asked once more without ML-KEM. If that works, and if the first one is
  cut again, something on the way cuts large first messages. It cuts browsers too, so it is a finding.
- An answer names one suite: the one that the server prefers. So questions 4 to 7 do not list all that
  it accepts. A key exchange with the RSA key of the certificate, or a Diffie-Hellman of 1024 bits, is
  only seen when the server prefers it.
- The handshake accepts every certificate. It reads them, and sends nothing after. An expired
  certificate, one of an unknown authority, or one for another name is an answer and not an error.
- Question 1 goes to one IPv4 and one IPv6 address. The others go to the first that answered, and to
  both when their answers differ.
- At most three connections at once. 5 seconds for each, 15 for all. A partial result says it.
- Behind a CDN, the answer is the CDN's. Say it: "this is Cloudflare's answer, not your server's".
- The rule about authorities reads each authority of the chain, then its root in the public list of
  Mozilla: a server rarely sends it. A private authority is not concerned.
- When a server forgets to send an authority of the public web, ciphound cannot read its key: `can't
  tell`. Some visitors cannot open this site at all.
- When only old versions answer, the update comes first: no fix about post-quantum is given.

### SSH

One connection. The server sends its name and its lists of algorithms before any login. ciphound
gives its own name, `SSH-2.0-ciphound_0.1.0`, so that an administrator sees who came. It reads the
lists and leaves.

- `sshd` counts visitors who leave without a login, and can block an address that insists. So: one
  connection for each run, never a loop.
- The lists do not say what a client gets: SSH follows the order of the *client*. ciphound compares
  them with the defaults of the last OpenSSH, in `rules/products/openssh.toml`. *Later*, with the
  `ssh` of this machine.
- The greeting can change at each connection: AWS CodeCommit puts the time in it. It is shown, never
  compared.

## Look at this machine (later)

**The tools: ask them, do not guess.** Two tools of the same version can choose differently, because
of a setting. ciphound opens a port on `127.0.0.1`, starts the tool, lets it connect, reads what it
offers and closes. Nothing leaves the machine, and it takes less than a second for each tool.

On macOS 27.3, `/usr/bin/ssh` offers post-quantum and still chooses P-256 with GitHub: Apple puts it
first in `/etc/ssh/crypto/apple.conf`. Its version number does not show it.

| Tool | How it is started |
|---|---|
| `ssh` | `ssh -o HostName=127.0.0.1 -p PORT ... git@github.com`, so that the settings for this host apply |
| `curl`, `git` | One request to `https://127.0.0.1:PORT/` |
| `python3`, `node`, `openssl` | One direct TLS connection to `127.0.0.1:PORT` |

- Only tools of a fixed list, with fixed arguments. Never a program of a project.
- Never as root: a program that a user can change must not run with more rights.
- The tool is sent to `127.0.0.1` only, from an empty folder, with a clean environment. What could
  take it elsewhere is off: `-q` for `curl`, no proxy for `git`, `-I -S` for Python. For `ssh`:
  `ProxyCommand=none`, `KnownHostsCommand=none`, `ControlPath=none`, `IdentityAgent=none`,
  `BatchMode=yes`. Without the second one, `ssh` can run a command of its settings first.
- `Match exec` in the SSH settings runs commands. Then `ssh` is not started: `can't tell`.
- On a Mac without the developer tools, `/usr/bin/git`, `python3` and `java` open a window instead of
  running. Check that they are installed first.

**The services.** ciphound lists the ports that listen, and asks each one like a server. The answer
of a running service is the truth. Its file only says where to change it, and it can be newer than
the service: "changed, not applied yet?".

**The packages.** OpenSSL and OpenSSH, with the version of the system. A distribution repairs old
versions, so an old number is not a flaw: say "no post-quantum by default", never "vulnerable".

Without root, a part is not visible. The report counts what it could not read.

## Look at a folder (later)

Recent software chooses post-quantum by itself. What holds it back is often one old line. So the
settings come first, and the code second.

| File | The lines that count |
|---|---|
| nginx | `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`, `ssl_conf_command` |
| `sshd_config`, `ssh_config` | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `Ciphers`, `MACs` |
| `openssl.cnf` | `Groups`, `MinProtocol`, `CipherString` |
| Terraform | `ssl_policy` on AWS and Google, `min_tls_version` on Azure |
| Dockerfile | The base image, and the OpenSSL that it brings |
| Certificates, public keys | Type, size, signature, end |
| Apache, HAProxy | `SSLProtocol`, `SSLOpenSSLConfCmd`, `ssl-default-bind-curves`, `ssl-min-ver` |
| Traefik, Envoy, Caddy | `curvePreferences`, `ecdh_curves`, `curves`, the lowest version |
| Kubernetes, `java.security` | TLS of an Ingress, keys of cert-manager, `jdk.tls.*` |

**A missing line counts too.** An AWS load balancer made without `ssl_policy` by CloudFormation, the
CDK or the command line still accepts TLS 1.0.

**Code:** Python, JavaScript, TypeScript and Go, read with [ast-grep](https://ast-grep.github.io).
Only clear settings: the lowest version, a list of groups or ciphers, checks that are turned off, the
type and size of a key, the algorithm of a token.

| Trap | What ciphound does |
|---|---|
| MD5 or SHA-1 for a cache key | Listed, never `weak`. `usedforsecurity=False` is respected |
| A name in a comment or a text | Only a call or a setting counts |
| `!MD5` in a list of ciphers | `!`, `-`, `+` and `^` are read |
| Tests, copies of libraries | Shown apart, never fails CI |
| The size is not on the line | `can't tell` |

## CBOM (later)

**Read.** CycloneDX 1.6 and 1.7 from CBOMkit, cdxgen, Trivy and others. Each entry becomes a use
whose proof is "said by another tool". Then the same judge gives dates and fixes. The tests use files
made by the real tools.

**Write.** CycloneDX 1.7, or 1.6 when asked, checked with the official schema.

- The same uses give the same file, except the date and the serial number.
- `nistQuantumSecurityLevel` is 0 for RSA and elliptic curves. When it is not known, it is left out:
  0 does not mean "not checked".
- A hybrid group keeps its exact name, `X25519MLKEM768`, and the level of its post-quantum part.
- The name of a certificate holds a part of its fingerprint, or Dependency-Track joins two of them.
- Old and new reference fields are both written: the CBOMkit viewer only reads the old ones.
- State, date and fix go in `properties`, with the prefix `ciphound:`.

## What stops next

Each report ends with the next dates. ciphound does not only read them, it tries them:

| Change | How it is tried |
|---|---|
| The next `ssh` of OpenSSH | Take the old Diffie-Hellman out of the lists. Is something left? |
| The next `sshd` of OpenSSH (*later*) | The same, with the lists of the clients of this machine |
| Chrome, Edge and Apple on 15 March 2027 | Is there a P-256 authority in the chain? |
| The end of a certificate or a version | Its date |

`ciphound without p-256` (*later*) uses the same code, with a change of your own.

| Place | How |
|---|---|
| TLS server | One more question, with every group except this one, and a look at the chain |
| SSH server, tools | What is left in the lists |
| Folder, CBOM, memory | The lines and entries that name nothing else |

The answer is "still works, with X25519MLKEM768", "stops", or `can't tell`.

## Memory (later)

One JSON file for each place, in `~/.local/share/ciphound`. Only the user can read them.

- It gives "since 29 December: 1 fixed, 1 new", and lets `ciphound p-256` answer for every place.
- It holds uses, never a file content, a key or a secret.
- An old look is shown with its age.
- `ciphound forget` erases it. In CI, nothing is kept.

## cbom.lock (later)

A project says in git which cryptography it uses. A pull request that changes it shows it.

```toml
# The cryptography of this project. Written by `ciphound lock`: a change here deserves a look.
version = 1

[[use]]
algorithm = "RSA-2048"
role = "signature"
file = "src/auth/token.py"
accepted = "The partner only reads RS256"
until = 2027-12-31

[[use]]
algorithm = "X25519MLKEM768"
role = "key exchange"
file = "deploy/nginx.conf"
```

- No line numbers and no dates of writing: the file changes only when the cryptography does.
- A person can add `accepted` and `until`. ciphound keeps them.
- `ciphound lock --check` fails when a use is not in the file, or when `until` is over. It names the
  line. When a use is gone, it only says so.

## The website (later)

Type the name of a site, get the same answer as the program.

```
browser ─► Worker (Rust) ─► container (src/bin/probe.rs) ─► site:443
             │  pages, limits, judge, report
             └─► D1: results, for 30 days
```

- A Worker cannot open a connection to a site behind Cloudflare. So the look runs outside it, in a
  container, and returns facts only. The judge and the report run in the Worker: the same code as the
  program.
- **A result is private.** Its address holds a random secret, search engines are told to leave, and a
  button erases it. No list of the last checks, no ranking.
- Port 443 only, public addresses only. The name is resolved once, and the connection goes to that
  address.
- One look for each site in a day, then the saved one. A limit for each visitor.
- A page says who asks, what is sent, and how to be left out.

## What leaves the machine

| Who | What it learns | When |
|---|---|---|
| The server you name | A few ordinary connections from your address | A command that names it |
| The website of ciphound | That this address downloads the dates | When you look at a server, once a day at most. Never with `--offline` |
| Nobody | | Everything else: this machine, a folder, a CBOM, the memory, `lock` |

## Security

| Danger | Answer |
|---|---|
| A server, a file or a CBOM made to hurt | Size limits, readers that never panic, tests with damaged answers |
| Text that rewrites the terminal, or enters a command | Everything goes through `clean` |
| A false fix | Commands only come with the program. A test for each one |
| A private key next to a certificate | Only the certificate blocks are kept. The key is never decoded |
| The website used to scan others | One port, public addresses, limits, saved results |

## Tests

No test of `cargo test` needs the network, or another program.

| What | How |
|---|---|
| The answers of servers | `tests/answers/recorded` holds what OpenSSL, LibreSSL and `sshd` said to ciphound, with invented names. `written` holds what no program of today can play: a cut, a silence, rubbish. |
| Question 1 | Its answer is encrypted, so a small TLS server inside the test plays it. |
| The screens | `tests/saved` holds what ciphound prints for each server. |
| Damaged answers | 100,000 damaged copies of the recorded answers. No reader may crash. |
| Each fix | The same server before and after the change: found, then not found. |
| Each line and command of `rules/products` | Typed in a container, on the real nginx, Apache, HAProxy, Caddy and OpenSSH. It needs Docker: `cargo test --test servers products -- --ignored`. |

## Dependencies

| Need | Choice |
|---|---|
| Command line, JSON, TOML, dates | `clap`, `serde_json`, `toml`, `jiff`, as in rootrex |
| Clean text on a terminal, as in rootrex | `unicode-general-category` |
| The full handshake of question 1 | `rustls` with `aws-lc-rs`, which has ML-KEM |
| Public authorities | `webpki-roots`, the list of Mozilla |
| Certificates | `x509-parser` |

| Later | Choice |
|---|---|
| Downloads | `ureq`, with the same `rustls` |
| Ports of this machine | `procfs` on Linux, `listeners` on a Mac |
| Code | `ast-grep-core`, with only the languages in use. Version pinned: it changes often |
| CBOM | Our own small types, checked with the official schema |
| Website | `worker` |

The questions of TLS and SSH, and the readers of settings, are our own code.

## Decisions

| Decision | Why |
|---|---|
| No grade | It hides two different risks, and it does not make people repair. A place, a date and a change do. |
| Settings before code | That is where the line that holds things back is. |
| Ask the tools of the machine | A version does not tell the settings. |
| One program for the terminal and the website | One result, one set of tests. |
| Dates can be downloaded, commands cannot | A stolen website must not put a command on a screen. |
| `can't tell` is an answer | A silent miss is worse than a doubt. |

## Not here

Repairing by itself, grades, key vaults and HSMs, VPNs, compiled programs, a walk of the whole disk,
deep analysis of Java. [CBOMkit](https://github.com/cbomkit/cbomkit) does the last one well, and
ciphound reads its CBOM.
