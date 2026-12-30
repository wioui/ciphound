<p align="center">
  <img src="web/public/img/whippet.9b6c57f1.svg" alt="An orange whippet with a purple scarf" width="132" height="96">
</p>

<h1 align="center">ciphound</h1>

<p align="center"><b>Where do we use it, and how do we fix it?</b></p>

**Will browsers still trust your site on 15 March 2027?** That day, Chrome, Edge, Firefox and Apple
refuse the certificates of P-256 authorities. ciphound says if yours is one of them, and what to
change.

Old cryptography stops, one algorithm after the other, and post-quantum takes its place. Show
ciphound a site, a server of mail, this machine, a project or a CBOM: it shows what they use, the day
it stops working, and the exact change.

```
$ ciphound old.example

  old.example                                            5 changes, 1 not read

  1  weak today: TLS 1.0 and TLS 1.1 are still accepted                test it
     Change   Allow only TLS 1.2 and TLS 1.3. If it is nginx, in the http
              block of nginx.conf, instead of each ssl_protocols line:
                ssl_protocols TLSv1.2 TLSv1.3;
     Or       Apache and HAProxy: --all
     Undo     Put the old line back
     Check    ciphound old.example

  Uses          TLS 1.3 with X25519
                SSH with ecdh-sha2-nistp384
  1 Jan 2030    The certificate of weak.example ends

  Can't tell    if it accepts post-quantum when nothing else is offered: the
                server cut the connection

  +4 more changes, 2 more not read: --all. Rules of 29 December 2026
```

The names are invented. This screen is the one of [tests/saved/old.txt](tests/saved/old.txt).

## Start

To try it on a site first, with nothing to install:
[ciphound.welvet.co](https://ciphound.welvet.co).

ciphound is one program for Linux and macOS, with no account and nothing to configure. On Windows,
use WSL. There are three ways to install it.

**1. The program, ready to run.** This is Linux on x86-64. The
[release page](https://github.com/wioui/ciphound/releases/latest) has `aarch64-unknown-linux-musl`,
`aarch64-apple-darwin` and `x86_64-apple-darwin` too.

```sh
curl -LO https://github.com/wioui/ciphound/releases/latest/download/ciphound-x86_64-unknown-linux-musl.tar.gz
tar -xzf ciphound-x86_64-unknown-linux-musl.tar.gz
sudo install -m 0755 ciphound-*/ciphound /usr/local/bin/
```

On a Mac, a file that a browser downloaded does not start: run
`xattr -d com.apple.quarantine ciphound-*/ciphound` first. When there is no `/usr/local/bin`, make it
with `sudo mkdir -p /usr/local/bin`. [docs/ci.md](docs/ci.md#any-other-ci) checks which workflow built
the archive.

**2. With [uv](https://docs.astral.sh/uv/), and nothing to install.** This is a Mac with an Apple
chip. The release page has the `.whl` file of each system.

```sh
uvx --from https://github.com/wioui/ciphound/releases/download/v0.1.2/ciphound-0.1.2-py3-none-macosx_11_0_arm64.whl ciphound example.com
```

**3. From the source.** It needs [Rust](https://www.rust-lang.org/tools/install) 1.90 or later and a C
compiler.

```sh
cargo install --git https://github.com/wioui/ciphound --locked
```

Then ask from outside, and on the server itself:

```sh
ciphound example.com             # what a visitor gets: the site and its SSH
ciphound mail.example.com:993    # a server of mail
ciphound /etc/ssh/sshd_config    # the settings of SSH, with the line to change
ciphound /etc/nginx              # those of nginx
```

ciphound is only on GitHub: a package with this name somewhere else is not this program.

## Commands

| Command | What it answers |
|---|---|
| `ciphound` | What do the tools and services of this machine really use? |
| `ciphound example.com` | What does this server use, and what stops working next? Its site and its SSH. |
| `ciphound mail.example.com:993` | The same for a server of mail: SMTP, IMAP and POP3, with STARTTLS. |
| `ciphound a.example b.example` | The same for many places at once, the worst first. |
| `ciphound ./code` | What do the files of these projects use? Settings, certificates and, experimental, code. |
| `ciphound cbom.json` | The same, from the CBOM of another tool. |
| `ciphound without p-256 example.com` | What stops working without it? |
| `ciphound lock` | Writes `cbom.lock`, the cryptography of a project. `--check` fails in CI on a new one. |

A word is a file or a folder when one exists with this name, and a server if not: `./example.com`
is always the folder, and `example.com:8443` asks one port. ciphound keeps nothing: each run looks
again.

`--all` shows every change and every use, with the proof. `--json`, `--html` and `--cbom` change the
format, and `-o` writes a file. `--profile eu`, `nist` or `cnsa2` says what does not match these
rules, and `--fail-on` makes a CI job fail. More in [docs/commands.md](docs/commands.md).

## The words of the screen

| On screen | JSON | Meaning |
|---|---|---|
| weak today | `weak` | Broken or refused today: TLS 1.0, RC4, RSA-1024, a SHA-1 signature. |
| stops on 15 March 2027 | `stops` | Somebody said that they will refuse it. With who, when and the link. |
| readable later | `readable_later` | The key exchange is not post-quantum. What is recorded today can be read with a large quantum computer. |
| change one day | `plan` | It has to change one day, and nothing refuses it yet: RSA and elliptic curve signatures. |
| can't tell | `cant_tell` | No answer, not readable, or unknown. Never counted as fine. |
| fine | `fine` | Nothing known against it. |

| Fix | Meaning |
|---|---|
| change a line | A setting holds it back. |
| upgrade | The version is too old. |
| new certificate | The certificate has to be made again. |
| waits for Apple | Only someone else can change it. The name says who. |

Each fix says its risk: `safe` when nothing is expected to stop working, `test it` when an old
client could, `your call` when only your team knows. More in [docs/words.md](docs/words.md).

## What it never does

- **It changes nothing.** It reads, and you make the change. It writes `cbom.lock` when you ask,
  and the file named with `-o`.
- **No login, no attack.** It sends what a browser, a mail program or an SSH client sends before the
  login, and leaves.
- **Private keys are never opened.** When a file holds a certificate and a key, only the
  certificate is read.
- **A doubt is never shown as fine.** It says `can't tell`, why, and what to do about it. So does a file
  that names cryptography and that ciphound does not read, a link that leaves the folder, and an include
  that leads nowhere.
- **No command comes from outside.** A server, a file or a CBOM gives data, never a line to run.
- **On your machine, it starts six of your tools:** `ssh`, `git`, `curl`, `python3`, `node` and
  `openssl`, with fixed arguments, toward `127.0.0.1`, never as root. On a Mac, it also starts
  `lsof` and `ps` of the system, to see what listens. See [docs/machine.md](docs/machine.md).

## What leaves the machine

| Who | What it learns | When |
|---|---|---|
| The server you name | A few ordinary connections from your address | A command that names it |
| Your DNS resolver | The name of this server | The same command |
| Nobody | | Everything else: this machine, a folder, a CBOM, `lock` |

No telemetry, and no account.

## In CI, and for coding agents

```sh
ciphound example.com --fail-on stops    # exit code 1 when something is weak or stops
ciphound lock --check                   # exit code 1 for a new use, or a doubt that nobody accepted
xargs ciphound < servers.txt            # many servers, one line for each
```

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
- uses: wioui/ciphound@v0
```

The action checks a project against its `cbom.lock`: a pull request that brings a new use of
cryptography fails, and names the line. More in [docs/ci.md](docs/ci.md). A coding agent can ask,
make the change and ask again: answers and errors are JSON with fixed names, in
[docs/json.md](docs/json.md), and there is a [skill](skills/ciphound/SKILL.md) to copy.

## Limits

- ciphound sees only a part of what you have: what a server answers, what your tools offer, and
  what is written in files. Behind a CDN, the answer is the CDN's, and ciphound says so.
- It does not read compiled programs, key vaults, HSMs or VPNs, and it does not walk the whole disk.
- What it finds in code is experimental: clear settings and the imports of weak algorithms, in Python,
  JavaScript, TypeScript and Go. A value behind a variable is `can't tell`, and so is a file of another
  language, such as Java, C or Rust, when it names cryptography.
- The files of tests are read apart: the screen says what is weak in them, and does not count it.
- `--profile` names the rules that something does not match, never that a company follows them.
- The dates are those of the program: each report ends with the day of its rules.
- On 40 servers, we compared it with `openssl` and `ssh-keyscan`. [docs/accuracy.md](docs/accuracy.md)
  has the numbers, each difference, and what was never measured.
- The website, [ciphound.welvet.co](https://ciphound.welvet.co), looks at the TLS of a site on port
  443 only, from our address. The program does the rest.

## More

[Commands](docs/commands.md) · [Words](docs/words.md) · [JSON](docs/json.md) · [CI](docs/ci.md) ·
[CBOM, profiles and HTML](docs/cbom.md) · [This machine](docs/machine.md) ·
[Rules](docs/rules.md) · [Accuracy](docs/accuracy.md) · [How it works](ARCHITECTURE.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

Apache-2.0. What the program holds from others is in [NOTICE](NOTICE).
