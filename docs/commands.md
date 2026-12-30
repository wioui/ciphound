# Commands

```
ciphound [PLACE ...] [options]
```

| Command | What it answers |
|---|---|
| [`ciphound`](#this-machine) | What do the tools and services of this machine really use? |
| [`ciphound example.com`](#a-server) | What does this server use, and what stops working next? |
| [`ciphound mail.example.com:993`](#a-server-of-mail) | The same for a server of mail. |
| [`ciphound a.example b.example`](#many-places) | The same for many places at once, the worst first. |
| [`ciphound ./code`](#a-folder) | What do the files of these projects use? |
| [`ciphound cbom.json`](#a-cbom) | The same, from the CBOM of another tool. |
| [`ciphound without p-256 example.com`](#without-an-algorithm) | What stops working without it? |
| [`ciphound lock`](#lock) | Writes `cbom.lock`, the cryptography of a project. |

A word is a file or a folder when one exists with this name, and a server if not. `./example.com` is
always the folder. ciphound keeps nothing between two runs: each one looks again.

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
  15 Jan 2027   Apple forbids new certificates signed by a P-256 authority.
                IT1 is one: a renewal needs another
  15 Mar 2027   New certificates last 100 days at most. The one of
                p256.example lasts 192 days. Make its renewal automatic
  20 Jun 2027   The certificate of p256.example ends

  Everything: --all. Rules of 29 December 2026
```

- Port 22 is asked for SSH, the others for TLS. An answer that starts with `SSH-` is an SSH server,
  on any port.
- The address of a page works too: `ciphound https://example.com/page` asks `example.com`.
- A name with other letters than ASCII is given in its `xn--` form.
- ciphound sends what a browser or an SSH client sends before the login: a few connections for
  TLS, one for SSH. [ARCHITECTURE.md](../ARCHITECTURE.md#look-at-a-server) lists each question.
- A renewal is a new certificate. So a date also counts when the one of today ends before it: ciphound
  says who signs the one of today, and to look again after the renewal.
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

## A server of mail

```sh
ciphound mail.example.com:25     # between servers, and 587 for the people who send
ciphound mail.example.com:993    # IMAP. 995 is POP3, and 465 is SMTP
ciphound mail.example.com:143    # IMAP after STARTTLS, and 110 is POP3
```

The answer has the same form as the one of a site, with other rules, because no browser opens it:

- On the ports 25, 587, 143 and 110, the server speaks in clear first. ciphound says
  `EHLO ciphound.invalid`, or nothing for IMAP and POP3, asks for STARTTLS, and then looks at TLS. It
  gives no address and sends no message.
- A server without STARTTLS there is an error, with the exit code 2.
- The dates of browsers are not for mail. The one of Apple is: its Mail uses the list of Safari.
- Port 25 is between servers, and the sender does not have to check the certificate. So no date of a
  certificate counts there, and neither does a connection without one, that Postfix offers by default.
- The change is for Postfix on 25, 465 and 587, and for Dovecot on the others: "If it is Postfix".
- Many providers close port 25 toward the outside. Then the answer is `no answer in time`: ask from
  another network.

## Many places

```sh
ciphound a.example b.example ./code cbom.json
xargs ciphound < servers.txt                     # one name on each line
xargs ciphound --fail-on stops < servers.txt     # for CI
```

```
$ ciphound good.example old.example nothing.example p256-short.example cuts-new.example p256.example git.cloud.example

  7 places                                    5 to change, 1 without an answer

  old.example         weak today: TLS 1.0 and TLS 1.1 are still accepted
                      +4 more changes, 1 not read
  p256-short.example  stops on 15 March 2027
                      15 Mar 2027: Chrome, Edge, Firefox and Apple refuse a
                      site with a P-256 authority
  p256.example        stops on 15 March 2027: Chrome, Edge, Firefox and Apple
                      refuse the P-256 key of its authority IT1
  git.cloud.example   stops with the next OpenSSH: SSH only has the old
                      Diffie-Hellman, and the next ssh turns it off
                      waits for Microsoft
  cuts-new.example    readable later: TLS uses X25519, and not post-quantum
                      1 not read
  nothing.example     nothing.example does not answer. port 443: nothing
                      listens there, port 22: nothing listens there
  good.example        nothing to change
                      26 Feb 2027: The certificate of good.example ends

  More: ciphound old.example. Rules of 29 December 2026
```

- The worst comes first. A place that does not answer has its line, and hides no other.
- `--all` puts the whole screen of each place before this table. `--json` has one document for each:
  see [json.md](json.md#many-places).
- `--html` and `--cbom` are for one place. `lock` and `without` too.
- At most 200 places for one run, and 8 at the same time.
- The exit code is 2 when one place has no answer, also with `--fail-on`: nobody knows what it has.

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
| Certificates and public keys, whatever the name of the file, in PEM or in DER. SSH public keys, `authorized_keys`, `known_hosts`. | Type, size, signature, end. The root of the public web above a certificate, as for a site. Never a private key. |
| Diffie-Hellman parameters | The size of the prime. |
| Python, JavaScript, TypeScript, Go. **Experimental** | Clear settings: the lowest version, a list of groups or ciphers, a check that is turned off, the type and size of a key, the algorithm of a token. And the import of a weak algorithm, such as `crypto/rc4` or `ARC4`. |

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
  26 Dec 2036   The certificate of shop.example ends. It is in
                certs/shop.example.crt:1

  Can't tell    app/tokens.py:6: the value is not on this line

  +37 more changes: --all. Rules of 29 December 2026
```

- The first line counts the changes, and what could not be read. `nothing to change` is only there when
  both are zero.
- Each change names its file and its line. In a file of settings, it gives the new line when it
  knows it, and the commands to run after.
- A file is known by its name or by what it holds: `sites-available/shop.example.com` is a file of nginx,
  and so is `nginx.conf.j2`.
- A name in a comment or in a text is nothing: the code is parsed, and only a call, a setting or an
  import counts.
- An import is a use, also when the line that calls it was not found: `crypto/rc4` is `weak today`.
- A value that a variable fills in is `can't tell`, with the line to look at. So is an old version that a
  table, a list or another function gets: "TLS 1.0 is named there, and nothing shows if it is used". A
  comparison is nothing.
- MD5 or SHA-1 in code is `can't tell` too. It is weak for a signature or a password, and not for
  a cache key: nothing in the code says which.
- What is found in code is experimental: check the line before you change it.

### What was not read

The line `Read` counts every file. One that ciphound does not read is `can't tell` when it names
cryptography, and counted as `without cryptography` when it does not. So are pictures, and texts for
people such as `README.md`. No file is left out in silence.

| What | The answer |
|---|---|
| Java, Kotlin, C#, Ruby, PHP, C, Rust, Swift, Vue, shell scripts, Dockerfiles and other languages | `can't tell`, with their number, when one names cryptography |
| Settings of a kind that ciphound does not know, such as `application.properties` | The same |
| A link | What it leads to is read where it is, in the same folder. If it leaves the folder, `can't tell` |
| `include` in nginx, Apache, HAProxy, Caddy or OpenSSH | The files are read. When they are not in the folder, `can't tell`, with the path |
| A certificate that the settings of nginx or Apache name, and that is not in the folder | A line `Not read`: ask its site |
| A private key alone | `can't tell`: ciphound never opens one. With its certificate or its public key next to it, nothing is missing |
| A program, an archive, a store of keys such as `.jks` or `.p12`, a CBOM in a folder | `can't tell` |
| A file larger than 1 MB, or that cannot be opened | `can't tell`, when it can hold something |
| More than 20,000 files and folders, or 24 folders deep | `can't tell`: give a smaller folder |

Three kinds of folders are apart, and the screen names them:

- **What a tool made:** `.git`, `node_modules`, `.venv`, `__pycache__`, `.terraform` and the like are never
  opened.
- **The code of others:** `vendor`, `third_party`, `target`, `dist` and `build` are not opened when git
  ignores them. When they are in git, they are a part of the project: their settings are read, and their
  code is `can't tell`.
- **Tests:** the folders `tests`, `test`, `__tests__`, `spec` and `testdata`, and the files `test_*.py`,
  `*_test.go`, `*.test.ts`, `*.spec.ts` and the same for JavaScript. Their weak settings are there on
  purpose. So the line `Tests` says what is weak in them, and nothing of it is counted. To count them, name the
  folder: `ciphound ./code/tests`. A folder `test` next to `prod`, or in `overlays` or `environments`, is a
  place where the project runs: it is read as the others.

### Leave files out

`.ciphoundignore`, at the top of the folder, has one name on each line. `*` is for any text.

```
# Kept for the history
old/
*.pem.txt
```

A name alone is for every folder, and `lab/keys` for this one only. The line `Skipped` counts them. To
accept a doubt for some time, and not forget it, use [cbom.lock](ci.md#accept-a-doubt).

One file of a kind that ciphound does not read is an error, and not an empty answer:

```
$ ciphound Cargo.lock
ciphound: Cargo.lock is not a kind of file that ciphound reads
  It reads the settings of servers, certificates, public keys, code and CBOMs.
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
  stops         cmd/proxy/main.go:15        it names nothing else
  stops         deploy/k8s/ingress.yaml:16  it names nothing else
  stops         deploy/traefik.yml:5        it names nothing else
  stops         keys/deploy.pub:1           it names nothing else
  stops         web/session.ts:5            it names nothing else
  stops         certs/shop.example.crt:1    it names nothing else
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
ciphound lock --check       # exit code 1 for a new use, or for a doubt that nobody accepted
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
| `--check` | With `lock`: fails for a use that is not in `cbom.lock`, and for a doubt that nobody accepted there. |
| `--version` | Shows the version. |
| `-h`, `--help` | Shows the help. |

One format for each run: `--json` wins, then `--cbom`, then `--html`.

Without a terminal, such as in the log of a job, the first screen has no limit of height. A date when
something is refused is on the screen whatever its size.

`lock` only prints text on the screen: the format options and `-o` change nothing there. `without`
has text and `--json`: `--html`, `--cbom`, `--all` and `--profile` change nothing there.

`--fail-on` reads from the worst. Each value also fails for the ones before it:

| Value | The exit code is 1 when something is |
|---|---|
| `weak` | weak today |
| `stops` | weak today, or stops |
| `readable-later` | one of these, or readable later |
| `any` | one of these, `change one day` or `can't tell`. Also when something that counts was not read. |

A certificate that ended is weak today, and one that ends soon stops: both count here.

The key exchange RSA and the old Diffie-Hellman, where only old clients still use them, are
[readable later](words.md#readable-later): `weak` and `stops` do not fail for them.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | ciphound looked, whatever the answer. |
| 1 | `--fail-on` or `lock --check` found something. |
| 2 | An error: a wrong option, a server that does not answer at all, a file that cannot be read. With many places, one of them is enough. |

An error goes to stderr, with what to do next. The answer goes to stdout.

## Colours

ciphound follows [`NO_COLOR`](https://no-color.org). `FORCE_COLOR=1` keeps the colours in a file
or in the log of a CI job.
