# This machine

```sh
ciphound
```

What do the tools and services of this machine really use? Two tools of the same version can
choose differently, because of a setting. So ciphound does not guess from a version number: it
asks them.

This is a part of the screen on a Mac:

```
  This Mac                                                            1 change

  1  readable later: /usr/bin/ssh chooses P-256 before post-quantum    test it
     Where    /etc/ssh/crypto/apple.conf:9
     Change   At the top of ~/.ssh/config, which is read before this line:
                Host *
                  KexAlgorithms ^mlkem768x25519-sha256
     Undo     Remove these two lines
     Check    ciphound

  readable later: /usr/bin/git, curl, python3 and openssl have no post-quantum
  Waits for Apple. Only an update of macOS changes its tools

  Tools         your ssh, python3, node and openssl offer post-quantum
```

Here the terminal starts other programs for `python3` and `openssl` than those of `/usr/bin`:
each one is asked.

## What it does

1. It lists the ports that listen on this machine.
2. For each tool, it opens a port on `127.0.0.1`, starts the tool, lets it connect, reads its
   first message, and closes. The first message says what the tool offers. Then the tool is
   stopped.
3. It asks the ports that listen, as it asks a server.

Nothing leaves the machine. It takes a few seconds.

## The tools

Only six tools, and no other: `ssh`, `git`, `curl`, `python3`, `node` and `openssl`. ciphound
looks for them in the folders of your `PATH`. A folder that is not written from `/` is skipped: it
could be in a project.

When two programs have one name, such as `/usr/bin/ssh` and the one of Homebrew, each one is
asked, up to four for a name. The first is the one that your terminal starts.

The arguments are fixed. `PORT` is the port that ciphound opened.

| Tool | How it is started |
|---|---|
| `ssh` | `ssh -o HostName=127.0.0.1 -p PORT -o BatchMode=yes -o CanonicalizeHostname=no -o ProxyCommand=none -o KnownHostsCommand=none -o ControlPath=none -o ControlMaster=no -o IdentityAgent=none -o PKCS11Provider=none -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o ConnectTimeout=3 any-server.invalid` |
| `curl` | `curl -q -s -k --noproxy '*' --max-time 3 https://127.0.0.1:PORT/` |
| `git` | `git -c http.proxy= -c http.sslVerify=false -c protocol.allow=never -c protocol.https.allow=always -c credential.helper= -c url.https://127.0.0.1:PORT/.insteadOf=https://127.0.0.1:PORT/ ls-remote https://127.0.0.1:PORT/x.git` |
| `python3` | `python3 -I -S -c CODE`, where the code opens one TLS connection to `127.0.0.1:PORT` |
| `node` | `node -e CODE`, where the code opens one TLS connection to `127.0.0.1:PORT` |
| `openssl` | `openssl s_client -connect 127.0.0.1:PORT` |

- **Only `127.0.0.1`.** The name `any-server.invalid` exists nowhere. It is there so that only
  your settings for every server apply. `HostName` sends the connection to `127.0.0.1`, and
  `CanonicalizeHostname=no` keeps `ssh` from asking the network for a name.
- **A clean environment.** The tool gets `PATH`, `HOME`, `USER` and `LANG`, and nothing else: no
  proxy, no variable of a project. `git` also gets `GIT_TERMINAL_PROMPT=0` and `NO_PROXY=*`.
- **Not from your project.** The tool starts in `/var/empty`, or in `/`.
- **No input, no output.** It cannot ask you for a password, and what it prints is thrown away.
- **A short time.** Three seconds for a tool, then it is stopped, with what it started: `git` has
  a helper for HTTPS.
- **What could take it elsewhere is off.** `-q` keeps `curl` from its settings file. `-I -S` keeps
  Python from the variables and the packages of the user. For `git`: only HTTPS, so that a rule
  that rewrites addresses cannot make it start `ssh`, and no credential helper. For `ssh`: no
  proxy command, no command for known hosts, no shared connection, no agent, no key on a card.
- **Nothing is written.** `ssh` keeps no known host: its file is `/dev/null`.

For TLS, ciphound sends nothing: it reads the first message and closes. So the tool never gets a
certificate, and never sends a request. For SSH, ciphound gives its own name,
`SSH-2.0-ciphound_0.1.2`, reads the lists of `ssh`, and closes before any key exchange.

What it reads:

- For `curl`, `git`, `python3`, `node` and `openssl`: the versions of TLS and the groups that the
  tool offers.
- For `ssh`: its lists of key exchanges, host keys, ciphers and MACs, in its own order. The first
  name of a list is what `ssh` gets from a server that has everything.

## The settings of ssh

`ssh` can run commands from its settings. So ciphound reads them before it starts `ssh`:
`~/.ssh/config`, the `ssh_config` of the system, and the files that they include.

| What ciphound finds | What it does |
|---|---|
| `Match exec`, which runs a command at each start | It does not start `ssh`. The answer is `can't tell`: "its settings run a command: Match exec, in ~/.ssh/config:12". |
| A file that cannot be opened, an `Include` with a variable, too many files | The same: "its settings cannot be checked". |
| A `KexAlgorithms` line for every server | It is the line to change, with its file and its number. |
| A `KexAlgorithms` line under a `Match` that only `ssh` can answer | `can't tell` whether it applies. |

ciphound also looks for what is written for GitHub, such as `Host github.com` or `Match host`. When these
lines only have what [GitHub refuses](https://github.blog/changelog/2026-09-22-security-improvements-for-ssh/)
from 13 January 2027, the screen says so, with the line. They are read, and no connection is made.

To see it yourself: `ssh -G any-server` shows what `ssh` uses. With a `Match exec`, it runs that
command.

## Never as root

A program that a user can change must not run with more rights. So with `sudo`, ciphound starts
no tool. It only asks the services.

| Run | Tools | Services |
|---|---|---|
| `ciphound` | Asked | Those that your account can see |
| `sudo ciphound` | Not started: "ciphound does not start a tool as root" | Also those of other users |

Without root, the report counts one thing as not read: "the programs of other users". Its next
step is `sudo`.

## The services

- Port 22 of `127.0.0.1` is always asked. The other ports that listen come from `/proc/net/tcp`
  and `/proc/net/tcp6` on Linux. On a Mac they come from `/usr/sbin/lsof`, with the name of their
  program: ciphound starts it by its full path, with an empty environment.
- At most 12 ports, and the usual ones for TLS first: 443, 8443, 993, 995, 465, 636, 6443, 9443.
- One second for a connection, four seconds for all. A slow port does not keep the report.
- Each port is asked as a server is, at `127.0.0.1` or `::1`. On a Mac, a port that listens on one
  address of the machine only is asked there. What answers neither TLS nor SSH is left out.

The answer of a running service is the truth. Its settings file only says where to change it.

On a Mac, a port can belong to an application, or to macOS itself. Such a service has no settings
of its own, so its fix waits: for the application, by the name of its `.app` folder, or for Apple.
`/bin/ps` gives the path of the program, and ciphound starts it as it starts `lsof`. For an
application called Shop:

```
  weak today: port 8022: SSH still offers diffie-hellman-group14-sha1
  Waits for Shop. Only an update of Shop changes it
```

## The first screen

| Line | Content |
|---|---|
| `Tools` | Among the tools that your terminal starts, those that offer post-quantum. |
| `Listens` | The ports that answer TLS or SSH, with the program when it is known. |
| `System` | The name and the version of the system. |
| `Policy` | On Red Hat and Amazon Linux, the crypto policy: it chooses for all programs. |

## The fixes

| Tool | Fix |
|---|---|
| In `/usr/bin` of a Mac | Waits for Apple: only an update of macOS changes it. Three tools or more are one line on the first screen. |
| Installed with Homebrew, `ssh` excepted | `brew upgrade`, with the name of its package. |
| On a system with a crypto policy, `ssh` excepted | `update-crypto-policies --set DEFAULT:PQ`, for all programs. |
| An `ssh` that has post-quantum and does not put it first | Two lines at the top of `~/.ssh/config`: `Host *`, then `KexAlgorithms ^mlkem768x25519-sha256`, or `^sntrup761x25519-sha512@openssh.com` for an older `ssh`. `Where` names the line that sets the order today. |
| Any other | Update it, with the TLS library that it uses. |

## What it does not do

- It starts no program of a project, and no tool outside the list. On a Mac, `lsof` and `ps` of
  the system are the only other programs that it runs.
- It makes no login, and sends no key: the other end of each connection is ciphound itself.
- It does not read the installed packages, compiled programs, or the whole disk.
- On a Mac without the developer tools, `/usr/bin/git` and `/usr/bin/python3` open a window instead
  of running. ciphound does not start them: `can't tell`, with `xcode-select --install`.
- It changes no setting. You make the change, and `ciphound` checks it.
