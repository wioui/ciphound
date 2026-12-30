# CI

Two ways to make a job fail:

- [`--fail-on`](#--fail-on): a server, a folder or a CBOM has something weak, or something that stops.
- [`cbom.lock`](#cbomlock): a change brings a use of cryptography that the project did not have.

For `--json`, see [json.md](json.md).

## --fail-on

```sh
ciphound example.com --fail-on stops
ciphound ./deploy --fail-on weak
```

| Value | The exit code is 1 when something is |
|---|---|
| `weak` | weak today |
| `stops` | weak today, or stops |
| `readable-later` | one of these, or readable later |
| `any` | one of these, `change one day` or `can't tell`. Also when something that counts was not read. |

| Exit code | Meaning |
|---|---|
| 0 | ciphound looked, and found nothing at this level. |
| 1 | `--fail-on` or `lock --check` found something. |
| 2 | An error: a wrong option, a server that does not answer at all, a file that cannot be read. With many places, one of them is enough. |

- Without `--fail-on`, the exit code is 0 whatever the answer.
- `--fail-on weak` and `--fail-on stops` let pass what only old clients still get from a server: the key
  exchange RSA and the old Diffie-Hellman of TLS 1.2, when every client of today gets a better one.
  They are [readable later](words.md#readable-later). `--fail-on readable-later` fails for them.
- A doubt is never counted as fine: only `--fail-on any` fails for it, and the report always shows
  it.
- `ciphound without rsa ./code --fail-on stops` gives 1 when something stops without RSA.
- In the log of a job, a text that comes from a server or a file cannot give a command to GitHub:
  ciphound takes `::` and `##[` apart.

## cbom.lock

`cbom.lock` is the list of the cryptography that the files of a project use. It goes in git. A
pull request that changes the cryptography then shows it, and a reviewer sees it.

```sh
ciphound lock               # writes cbom.lock
git add cbom.lock
ciphound lock --check       # in CI
```

This is the start of the one of our tests, [tests/saved/project.lock](../tests/saved/project.lock):

```toml
# The cryptography of this project. Written by `ciphound lock`: a change here deserves a look.
version = 1

[[use]]
algorithm = "MD5"
role = "hash"
file = "app/client.py"

[[use]]
algorithm = "TLS 1.0"
role = "protocol"
file = "app/client.py"
```

- One `[[use]]` for an algorithm, in a role, in a file. There is no line number and no day of
  writing: the file changes only when the cryptography does. A line that moves is not a change.
- Two lines are yours. `accepted` says why the team keeps this use, and `until` is the last day
  that it is accepted. `ciphound lock` keeps both when it writes the file again.
- A `[[doubt]]` is something that ciphound could not read: see [below](#accept-a-doubt).

```toml
[[use]]
algorithm = "MD5"
role = "hash"
file = "app/client.py"
accepted = "A cache key"
until = 2027-06-30
```

`ciphound lock --check` fails with the exit code 1, and says why:

| It says | What to do |
|---|---|
| `deploy/extra-nginx.conf:1 uses SSL 3.0 (protocol): it is not in cbom.lock` | Remove the new use. Or run `ciphound lock` and commit the file: the pull request shows the new use. |
| `cbom.lock, line 4: MD5 in app/client.py was accepted until 30 June 2026` | Make the change. Or give a new day, with a reviewer who agrees. |
| `cbom.lock, line 4: MD5 in app/client.py has an until that is not a day: write it as 2027-12-31` | Write the day in this form. |
| `cbom.lock cannot be read: write it again with ciphound lock` | Run `ciphound lock`. |
| `can't tell: app/tokens.py:6: the value is not on this line. Nobody accepted it in cbom.lock, line 171` | Look at this line yourself, and write the value there. Or [accept the doubt](#accept-a-doubt). |
| `can't tell: .: ciphound does not read Java (3 files, such as src/A.java). It is not in cbom.lock` | Run `ciphound lock`, look at these files, then accept the doubt. |
| `cbom.lock, line 23: "…" has no day: write until = 2027-12-31` | Write until which day it is accepted. |

Another line is there to be read, and does not fail:

```
  deploy/traefik.yml no longer uses RSA (key exchange): ciphound lock removes it
```

- A use that is gone does not fail. `ciphound lock` takes it out of the file.
- `lock` says `can't tell` too, and does not fail.
- The files of tests are not in `cbom.lock`, nor those of [`.ciphoundignore`](commands.md#leave-files-out).
- Without a `cbom.lock`, `--check` is an error, with the exit code 2: write the file first.
- `lock` reads files only. It asks no server, and starts no tool.

### Accept a doubt

What ciphound could not read can hold a use that nobody sees. So `--check` fails for it, until a person
looks and says why it is accepted. `ciphound lock` writes each doubt, with an empty `accepted`:

```toml
[[doubt]]
reason = "ciphound does not read Java"
file = "."
accepted = ""
```

Look at these files, then write the reason, and the last day that it is accepted:

```toml
[[doubt]]
reason = "ciphound does not read Java"
file = "."
accepted = "The Java team has its own list, in java/CRYPTO.md"
until = 2027-06-30
```

- It needs both. Without `until`, or after this day, `--check` fails again: a doubt is never forgotten.
- `file` is `.` for a doubt about many files. One about a line does not say its number, so it does not move
  with the code.
- `*` is for any text, in `file` and in `reason`: `file = "legacy/*"` with `reason = "*"` accepts all the
  doubts of a folder. `ciphound lock` keeps your entry, and writes no other for them.
- `--check` still says how many doubts are accepted. A use is never hidden by an accepted doubt.
- `accepted` and `until` are the decision of a person, not of a program or of a coding agent.

## GitHub Actions

The action checks a project against its `cbom.lock`.

```yaml
name: cryptography

on:
  pull_request:
  push:
    branches: [main]

permissions: {}

jobs:
  lock:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # When you pin every action, write the hash of a release here too.
      - uses: wioui/ciphound@v0
```

| Input | Content |
|---|---|
| `folder` | The folder of the project, where `cbom.lock` is. By default, the whole repository. |

The action builds the ciphound of its own version, so it needs Rust on the runner, and the build takes
some minutes. The runners of GitHub have Rust.

## Any other CI

Each release has the program ready for Linux and macOS, and says which workflow built it:

```sh
gh release download v0.1.1 --repo wioui/ciphound --pattern 'ciphound-x86_64-unknown-linux-musl.tar.gz' --pattern SHA256SUMS
gh attestation verify ciphound-x86_64-unknown-linux-musl.tar.gz --repo wioui/ciphound
tar -xzf ciphound-x86_64-unknown-linux-musl.tar.gz
ciphound-*/ciphound lock --check
```

`gh attestation` needs [gh 2.49](https://github.com/cli/cli/releases/tag/v2.49.0) or later: the ones of
Debian 12 and Ubuntu 24.04 are older. Without it, compare the archive with the list of the release. This
shows a file that was damaged, and not who built it:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

On Linux the program holds everything that it needs: it runs on every distribution. Or build it from
its source, with Rust:

```sh
cargo install --git https://github.com/wioui/ciphound --locked
ciphound lock --check
```

## A server, every night

A date comes closer even when nobody changes the server. So ask again on a schedule:

```yaml
on:
  schedule:
    - cron: "17 5 * * *"

permissions: {}

jobs:
  server:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: cargo install --git https://github.com/wioui/ciphound --locked
      - run: ciphound example.com mail.example.com:993 --fail-on stops
```

For a list, one name on each line: `xargs ciphound --fail-on stops < servers.txt`. A server that does not
answer gives the exit code 2, so that a night without an answer is not a good one.

ciphound only sends what a browser sends before the login. Ask your own servers, or those of
someone who agrees.
