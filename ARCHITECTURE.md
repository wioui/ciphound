# Architecture

This is how the program works today. What is marked *later* is not built yet.

## The flow

```
 a server ─────┐
 this machine ─┤
 a folder ─────┼─►  look  ─►  uses  ─►  judge  ─►  answers  ─►  report
 a CBOM ───────┘                           ▲
                                         rules
```

| Part | What it does |
|---|---|
| **look** | Reads a place and returns facts, the *uses*. It never says if they are good. |
| **rules** | Data files: the names, what is weak, what stops and when, who said it, how to fix it. |
| **judge** | Joins both. Same uses, same rules, same day: same answers. It reads nothing else. |
| **report** | The screen, JSON, HTML, the CBOM and `cbom.lock`. |

Facts and judgement are apart: a rule can change tomorrow, what was seen cannot.

**One certificate, one answer.** From a site, a file or a CBOM, it goes through the same reader, the same
search of its root and the same judge. A test asks the three and compares.

## Folders

```
src/
  main.rs  cli.rs  lib.rs    the command line
  model.rs                   the objects below
  look/
    server.rs                a host: chooses TLS or SSH, and turns the answers into uses
    tls.rs  ssh.rs  mail.rs  the questions, and how to read the answers
    certificate.rs           a chain: its keys, its signatures, its authorities
    names.rs  bytes.rs       the names of TLS and SSH, and a reader of bytes
    machine.rs  machine/     the tools and the services of this machine
    files/                   the walk, what a file includes, what is not read, and one file for each
                             format: nginx, ssh, openssl, terraform...
    code/                    Python, JavaScript, TypeScript and Go, and the names of their libraries
    bom.rs  bom/             the CBOM of another tool, and how other tools write the names
  rules.rs  judge.rs         the rules, and what they say about a use
  fix.rs  fix/               what to change: on a server, in a file, in code, for a tool
  profile.rs                 what does not match the rules of NIST, the EU and CNSA 2.0
  without.rs                 what stops without an algorithm
  report/                    terminal, many (places), data (JSON), html, cyclonedx, lock, whippet
  clean.rs  console.rs  errors.rs  net.rs  shell.rs
  bin/probe.rs               the check of a server, for the website
rules/                       the data. build.rs refuses a rule without its source
tests/                       saved screens, saved answers of servers, a project, and the
                             programs to repair
web/                         the website
docs/  skills/ciphound/      the documentation, and a skill for coding agents
tools/  pyproject.toml       what a release holds: the archives, and the package for PyPI. And
                             accuracy.py, for docs/accuracy.md
action.yml                   the GitHub Action, which checks cbom.lock
```

## Objects

```rust
/// One use of cryptography, as it was seen.
struct Use {
    algorithm: String,  // P-256, X25519MLKEM768, RSA-2048, TLS 1.0
    written: String,    // the name where it was seen: ecdh-sha2-nistp256
    role: Role,         // key exchange, signature, authority, encryption, hash, protocol, library
    place: Place,       // a port of a server, a tool, a line of a file, or an entry of a CBOM
    standing: Standing, // chosen, offered, written in a file, said by a CBOM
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
| The file and the line | The new line, the undo, the check |
| The product and its version, from an SSH greeting. *Later*: from a package | The change for this version |
| The provider, from its name or its address | The setting of this provider |
| Only the answer of a site | What has to change, with the line for nginx. The first screen names the other products, and `--all` shows them |
| Only the answer of a server of mail | The same, with the line for Postfix or Dovecot: the port says which |
| The lists that an SSH server offers | The whole new line, never `-` or `^`: OpenSSH does them on its default list, and a shorter list would grow |

**One change for many places.** Fixes that are the same change are joined, as in rootrex. The order:
a certificate that ended or ends in three weeks, because it closes the site, then weak today, then the
nearest date.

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
| `algorithms.toml` | Names, other names, what a quantum computer breaks, what is weak today, what has to change one day, and what is weak or not by what it protects. |
| `changes.toml` | What stops, when, who said it. |
| `products/` | OpenSSH, OpenSSL, nginx, Postfix, Dovecot, Cloudflare, AWS and others: how to recognise them, and the fixes, by version. |
| `profiles/` | What the rules of NIST, the EU and CNSA 2.0 do not accept, and from which day. |

The fixes for the tools of this machine, for a line of a file and for code are not here: they are
sentences of the program, in `src/fix/`.

- A rule without `source` and `read` does not build.
- CI warns about a rule that nobody has read again for 90 days.
- Each change is made on the real program: see [Tests](#tests).
- What one site supports is never a rule. It changes in days: ask again.

**Dates move faster than releases.** Each report ends with the day of its rules. *Later*, when
ciphound looks at a server, it also downloads a newer `changes.toml` from its website, at most once a
day. The other commands never use the network. `--offline` will refuse this download. Today nothing is
downloaded, so the option is accepted and the help does not show it.

A stolen website must not put a command on a screen. So this file holds names, dates and links, never
a sentence: the program writes it. A link is shown only when its site is already in the built-in
rules. Fixes hold commands, and only come with the program.

**Profiles** answer "what does not match these rules?", with `--profile eu`, `nist` or `cnsa2`. The
answer names the rule, its date and its link: "Does not match NIST IR 8547 (deprecated) after 31
December 2030". It never says that a company is compliant: a program sees only a part of it. The
profile of the EU is a summary by ciphound, not an official list, and the screen says so.

## Look at a server

Without a port, ciphound asks 443 and 22 at the same time: the site and its SSH. Port 22 is often
closed, so it gets two seconds. `example.com:8443` asks this port only.

Port 22 is asked for SSH, the others for TLS. An answer that starts with `SSH-` is an SSH server, and
ciphound asks it again as one: `ssh.github.com` is SSH on port 443.

**Many places** are looked at 8 at a time. Each one has its own connections, its own time and its own
report, so a slow one takes nothing from the others. Only the table and the exit code join them.

### TLS

Question 1 uses a TLS library. For the others, ciphound writes the first message itself, the
ClientHello: a library refuses to offer what is old, so it cannot find out that a server still
accepts it.

| # | What it sends | What it learns |
|---|---|---|
| 1 | What a modern client sends, with a full handshake | The version, key exchange and certificate that a visitor gets |
| 2 | TLS 1.3, post-quantum groups only | Can it do post-quantum? Not asked when 1 got it, or got TLS 1.2 |
| 3 | TLS 1.3, the older groups only | The control for 2: does it accept this way of asking? |
| 4 | TLS 1.2, usual suites, the best first | Is TLS 1.2 open? What does it prefer? |
| 5 | TLS 1.2, weak suites only | RC4, 3DES, NULL, export, anonymous |
| 6, 7 | TLS 1.1, then 1.0, with a certificate and encryption | Old versions |
| 8 | TLS 1.2, only the suites where the key of the certificate encrypts | Is this key exchange still open? |
| 9 | TLS 1.2, only the suites with the old Diffie-Hellman | The same, and the size of its prime |
| 10 | The same as 4, without the old Diffie-Hellman | Is something left for a browser? Only asked when 1 got a clear no, and 4 got the old Diffie-Hellman |
| 11, 12 | TLS 1.1, then 1.0, with nothing to sign | Only asked when 6 or 7 began, then stopped: a Red Hat 9 says yes to TLS 1.0, then cannot sign with SHA-1. Can a client without this signature open it? |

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
- An answer names one suite: the one that the server prefers. A good first choice can hide a key
  exchange that TLS 1.2 should not use any more. So questions 8 and 9 offer nothing else.
- A server can prefer the old Diffie-Hellman, that Chrome and Firefox do not have. ciphound says that
  they refuse the site only after a clear no to questions 1 and 10.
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

### Mail

The ports 465, 993 and 995 start with TLS. On 25 and 587 (SMTP), 143 (IMAP) and 110 (POP3), the server
speaks in clear first: `src/look/mail.rs` asks for STARTTLS, then the questions are those of a site.

- SMTP needs a name: `EHLO ciphound.invalid`, a name that belongs to nobody. The name of this machine is
  not sent, and no address and no message are.
- A server of mail can wait before it answers, against spam. So the time is longer: 10 seconds for a
  connection, 45 for all.
- No browser opens it. So only a change with `mail = true` is for it, and no title talks of browsers.
- Port 25 is between servers. The sender does not have to check the certificate, so no date about it counts,
  and a connection without one is fine there. When TLS fails, a sender can send in clear: the change says so.

### SSH

One connection. The server sends its name and its lists of algorithms before any login. ciphound
gives its own name, `SSH-2.0-ciphound_0.1.2`, so that an administrator sees who came. It reads the
lists and leaves.

- `sshd` counts visitors who leave without a login, and can block an address that insists. So: one
  connection for each run, never a loop.
- The lists do not say what a client gets: SSH follows the order of the *client*. ciphound compares
  them with the defaults of the last OpenSSH, in `rules/products/openssh.toml`. *Later*, with the
  `ssh` of this machine.
- The greeting can change at each connection: AWS CodeCommit puts the time in it. It is shown, never
  compared.

## Look at this machine

**The tools: ask them, do not guess.** Two tools of the same version can choose differently, because
of a setting. ciphound opens a port on `127.0.0.1`, starts the tool, lets it connect, reads what it
offers and closes. Nothing leaves the machine. A tool gets three seconds, and all of them four and a
half.

On macOS 27.3, `/usr/bin/ssh` offers post-quantum and still chooses P-256: Apple puts it first in
`/etc/ssh/crypto/apple.conf`. Its version number does not show it.

| Tool | How it is started |
|---|---|
| `ssh` | `ssh -o HostName=127.0.0.1 -p PORT ... any-server.invalid`: a name that exists nowhere, so that only the settings for every server apply |
| `curl`, `git` | One request to `https://127.0.0.1:PORT/` |
| `python3`, `node`, `openssl` | One direct TLS connection to `127.0.0.1:PORT` |

- Only tools of a fixed list, with fixed arguments, found in the folders of `PATH` that are written
  from `/`. Never a program of a project.
- Never as root: a program that a user can change must not run with more rights. As root, ciphound
  starts no tool, and only asks the services.
- The tool is sent to `127.0.0.1` only, from an empty folder, with a clean environment. What could
  take it elsewhere is off: `-q` for `curl`, `-I -S` for Python. For `git`: no proxy, only HTTPS, no
  credential helper. For `ssh`: `ProxyCommand=none`, `KnownHostsCommand=none`, `ControlPath=none`,
  `IdentityAgent=none`, `CanonicalizeHostname=no`, `BatchMode=yes`. Without the second one, `ssh`
  can run a command of its settings first.
- The tool is the head of a group of its own, so that the end of its time also stops what it started.
- `Match exec` in the SSH settings runs commands. ciphound reads the settings first, and then `ssh`
  is not started: `can't tell`.
- On a Mac without the developer tools, `/usr/bin/git` and `/usr/bin/python3` open a window instead
  of running. They are not started: `can't tell`.

[docs/machine.md](docs/machine.md) has each argument.

**The services.** ciphound lists the ports that listen, and asks each one like a server: at most 12
ports, in four seconds. The answer of a running service is the truth. On a Mac, a port that is a part
of an application, or of macOS, waits for its maker: it has no settings of its own. *Later*: the
file of a service, which says where to change it, and can be newer than the service: "changed, not
applied yet?".

**The packages** (*later*). OpenSSL and OpenSSH, with the version of the system. A distribution
repairs old versions, so an old number is not a flaw: say "no post-quantum by default", never
"vulnerable".

Without root, a part is not visible. The report counts what it could not read.

## Look at a folder

Recent software chooses post-quantum by itself. What holds it back is often one old line. So the
settings come first, and the code second.

| File | The lines that count |
|---|---|
| nginx | `ssl_ecdh_curve`, `ssl_protocols`, `ssl_ciphers`, `ssl_conf_command` |
| `sshd_config`, `ssh_config` | `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `Ciphers`, `MACs` |
| `openssl.cnf` | `Groups`, `MinProtocol`, `CipherString` |
| Terraform | `ssl_policy` on AWS and Google, `min_tls_version` on Azure |
| Dockerfile (*later*) | The base image, and the OpenSSL that it brings |
| Certificates, public keys, in PEM or DER | Type, size, signature, end, and the root of the public web above |
| Apache, HAProxy | `SSLProtocol`, `SSLOpenSSLConfCmd`, `ssl-default-bind-curves`, `ssl-min-ver` |
| Traefik, Envoy, Caddy | `curvePreferences`, `ecdh_curves`, `curves`, the lowest version |
| Kubernetes, `java.security` | TLS of an Ingress, keys of cert-manager, `jdk.tls.*` |

**Nothing is skipped in silence.** A file has one of three ends: a reader knows it, nothing in it names
cryptography, or it is in doubt. `files/kinds.rs` has the words of cryptography that make the difference, and
the folders that a tool makes. `files/includes.rs` follows what a file includes: in the folder it is read,
and elsewhere it is a doubt. A link is never followed, because it can lead to any file of the machine: what
it leads to is read where it is, or is a doubt.

**A missing line counts too.** In Terraform, an AWS load balancer without `ssl_policy` still accepts
TLS 1.0. *Later*: the same in CloudFormation and the CDK.

**Code** (experimental): Python, JavaScript, TypeScript and Go, read with
[ast-grep](https://ast-grep.github.io).
Clear settings: the lowest version, a list of groups or ciphers, checks that are turned off, the type and
size of a key, the algorithm of a token. And the import of a weak algorithm, when no call in the file shows
it: `crypto/rc4` is `weak today`, MD5 is `can't tell`.

| Trap | What ciphound does |
|---|---|
| MD5 or SHA-1 for a cache key | `can't tell`, never `weak`: nothing in the code says what it protects. *Later*: `usedforsecurity=False` is respected |
| A name in a comment or a text | Only a call or a setting counts |
| `!MD5` in a list of ciphers | `!`, `-`, `+` and `^` are read |
| Copies of libraries | `node_modules` is not read. `vendor` and `dist` neither, when git ignores them. In git, their settings are read and their code is `can't tell` |
| A check that a test turns off | The files of tests are read apart, and not counted. In the others, the risk of its fix is `your call` |
| A folder `test` that is a place where the project runs | Next to `prod`, or in `overlays`, it is read as the others |
| A language that ciphound does not read, such as Java | `can't tell`, with the number of files, when one names cryptography |
| An old version in a table, a variable or a list | `can't tell`: nothing shows if it is used. A comparison is nothing |
| The size is not on the line | `can't tell` |

One file of a kind that ciphound does not read is an error: it is not a file with nothing to change.

## CBOM

**Read.** CycloneDX 1.6 and 1.7 from CBOMkit, cdxgen, Trivy and others. Each entry becomes a use
whose proof is "said by another tool". Then the same judge gives states and dates. When it does not say if a
public authority signed a certificate, and that can change the answer, it is a doubt. A CBOM does not say
which setting to change, so no fix is given. The tests hold the names as these tools write them.

**Write.** CycloneDX 1.7, or 1.6 when asked. Both were checked by hand with the official schema: no
test does it.

- The same uses give the same file, except the date and the serial number.
- `nistQuantumSecurityLevel` is 0 for RSA and elliptic curves. When it is not known, it is left out:
  0 does not mean "not checked".
- A hybrid group keeps its exact name, `X25519MLKEM768`, and the level of its post-quantum part.
- The name of a certificate holds a part of its fingerprint, or Dependency-Track joins two of them.
- Old and new reference fields are both written: the CBOMkit viewer only reads the old ones.
- State, standing, reason, dates and sources go in `properties`, with the prefix `ciphound:`. The
  fixes are in the JSON of ciphound, not in the CBOM.

## What stops next

Each report ends with the next dates. ciphound does not only read them, it tries them:

| Change | How it is tried |
|---|---|
| The next `ssh` of OpenSSH | Take the old Diffie-Hellman out of the lists. Is something left? |
| The next `sshd` of OpenSSH | The same, for the settings and the tools of a client: is something left without X25519 and P-256 alone? |
| GitHub on 13 January 2027 | Do the settings for `github.com` have something else than `ssh-rsa` and `diffie-hellman-group-exchange-sha256`? |
| Windows on 23 February 2027 | Is the root of the chain a P-256 one? |
| Chrome, Edge, Firefox and Apple on 15 March 2027 | Is there a P-256 authority in the chain? |
| A new certificate of a P-256 authority, from 15 January 2027 | Apple forbids it. Does the certificate of today come from one? Its renewal needs another |
| The end of a certificate or a version | Its date |

A date when something is refused is never hidden, whatever the height of the screen. It is said also when the
certificate of today ends before it: the renewal could come from the same authority.

`ciphound without p-256` asks the same question, with a change of your own.

| Place | How |
|---|---|
| TLS server | One more question, with every group except this one, and a look at the chain. A server can hold two certificates: ciphound asks as a visitor who cannot read the first one |
| SSH server, tools | What is left in the lists |
| Folder, CBOM | The lines and entries that name nothing else |

The answer is "still works, with X25519MLKEM768", "stops", or `can't tell`.

## cbom.lock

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
- What could not be read can hold a use that nobody sees. It is a `[[doubt]]`, and `--check` fails until a
  person writes `accepted` and `until`. A doubt has no accepted state without an end.

```toml
[[doubt]]
reason = "ciphound does not read Java"
file = "."
accepted = "The Java team has its own list"
until = 2027-06-30
```

## The website

Type the name of a site, get the same answer as the program. The code is in `web/` and in
`src/bin/probe.rs`.

```
browser ─► Worker (web/) ─► the probe, in a container (src/bin/probe.rs) ─► site:443
             │  pages, limits
             ├─► web/public/: the first page, its styles, fonts and images
             └─► D1: results, for 24 hours
```

- A Worker cannot open a connection to a site behind Cloudflare. So the look runs outside it, in a
  container: the probe. It looks, judges and writes the report with the same code as the program.
  The Worker has the pages, the limits and the saved results.
- The first page works without JavaScript, and loads nothing from another site. The Worker sets the
  headers of every response, also of a file.
- A result starts with three facts: until when browsers accept the certificate, the key exchange, and what
  is missing. The first one answers the question of the first page. The Worker reads them in the JSON of the program, and judges nothing itself.
- **A result is private.** Its address holds a random secret, and a button erases it. It opens for
  24 hours after the look, also a copy made later. No list of the last checks, no ranking.
- Search engines and AI stay out of the results. `robots.txt` closes them, each one says `noindex`,
  and a program that says it is a crawler gets a page that says no. The secret does the rest: a
  program can lie.
- Port 443 only, public addresses only. The name is resolved once, and the connection goes to that
  address.
- One look for each site in a day, then the saved one. A limit for each visitor, and one for each
  address that is looked at: many names can lead to the same machine.
- A page says who asks, what is sent, and how to be left out.

## What leaves the machine

| Who | What it learns | When |
|---|---|---|
| The server you name | A few ordinary connections from your address | A command that names it |
| Your DNS resolver | The name of this server | The same command |
| The website of ciphound (*later*) | That this address downloads the dates | When you look at a server, once a day at most. Never with `--offline` |
| Nobody | | Everything else: this machine, a folder, a CBOM, `lock` |

## Security

| Danger | Answer |
|---|---|
| A server, a file or a CBOM made to hurt | Size limits, readers that never panic, tests with damaged answers |
| Text that rewrites the terminal, or enters a command | Everything goes through `clean` |
| A false fix | Commands only come with the program. A test for each one |
| A private key next to a certificate | Only the certificate blocks are kept. The key is never decoded |
| The website used to scan others | One port, public addresses, limits, saved results |
| A project whose `cbom.lock` is a link to another file | Only an ordinary file is read or written |

## Tests

No test of `cargo test` needs the network. Only `tests/walk.rs` needs other programs: the `openssl` and the
`ssh-keygen` of the machine make its certificates and keys.

| What | How |
|---|---|
| The answers of servers | `tests/answers/recorded` holds what OpenSSL, LibreSSL and `sshd` said to ciphound, with invented names. `written` holds what no program of today can play: a cut, a silence, rubbish. |
| Question 1 | Its answer is encrypted, so a small TLS server inside the test plays it. |
| The screens | `tests/saved` holds what ciphound prints for each server. |
| A project | `tests/project` holds one file of each kind that ciphound reads, with invented names. `tests/saved` holds its screen, its CBOM, its `cbom.lock`, and what stops without an algorithm. |
| A folder | `tests/walk.rs` makes small projects: a link, an include, an unknown file, a folder of tests, a certificate in each form. |
| The same certificate at a site, in a file and in a CBOM | `tests/servers/same.rs` asks for the three, and compares. |
| The examples of the documentation | `tests/docs.rs` compares each one with `tests/saved`. |
| Damaged answers | 100,000 damaged copies of the recorded answers. No reader may crash. |
| Each fix | The same server before and after the change: found, then not found. |
| Each line and command of `rules/products` | Typed in a container, on the real nginx, Apache, HAProxy, Caddy, OpenSSH, Postfix and Dovecot. It needs Docker: `cargo test --test servers products -- --ignored`. |

## Dependencies

| Need | Choice |
|---|---|
| Command line, JSON, TOML, dates | `clap`, `serde_json`, `toml`, `jiff`, as in rootrex |
| Clean text on a terminal, as in rootrex | `unicode-general-category` |
| The full handshake of question 1 | `rustls` with `aws-lc-rs`, which has ML-KEM |
| Public authorities | `webpki-roots`, the list of Mozilla |
| Certificates | `x509-parser` |
| Code | `ast-grep-core` and `ast-grep-language`, with only Python, JavaScript, TypeScript and Go. Version pinned: it changes often |
| Ports of this machine | No dependency: `lsof` on a Mac, `/proc` on Linux |
| CBOM | No dependency: our own small types |
| Website | No dependency: the probe is this program, and its Worker is plain JavaScript |

| Later | Choice |
|---|---|
| Downloads | `ureq`, with the same `rustls` |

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

Repairing by itself, grades, a memory of what it saw, key vaults and HSMs, VPNs, compiled programs, a
walk of the whole disk, deep analysis of Java. [CBOMkit](https://github.com/cbomkit/cbomkit) does the
last one well, and ciphound reads its CBOM.
