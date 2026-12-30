# Security

## Report a vulnerability

Use [Report a vulnerability](https://github.com/wioui/ciphound/security/advisories/new) on GitHub.
Please do not open a public issue. You get an answer within 7 days.

Only the latest version gets fixes.

## What ciphound promises

The answers of a server, certificates, SSH greetings, the files of a project and CBOMs are
untrusted data. With any of them:

- a text from outside shows as text: it cannot change the terminal, an HTML report or the log of a
  CI job, and it does not enter a command that ciphound prints or runs;
- a reader does not crash, and stops at a size limit;
- no code of a project runs, and no program starts outside those of
  [docs/machine.md](docs/machine.md): six tools, and `lsof` and `ps` of the system on a Mac;
- a tool never starts as root, and only connects to `127.0.0.1`;
- a private key is never opened, and no secret is printed, kept or sent;
- nothing is written, except `cbom.lock` when you ask and the file named with `-o`;
- a server only gets what a browser, a mail program or an SSH client sends before the login, and only
  the server that you name gets it.

A way to break one of these is a vulnerability.

## What is a bug, and not a vulnerability

A wrong state, a date that moved, an algorithm that ciphound misses, a fix that does not work for
your product: open an issue. A [rule](docs/rules.md) with a better source is welcome too.

ciphound starts `ssh`, `git`, `curl`, `python3`, `node` and `openssl` from your `PATH`. It trusts
these programs, and the settings of your own account that it does not turn off. A program of your
`PATH` that is not what its name says is not a vulnerability of ciphound.
[docs/machine.md](docs/machine.md) says what it turns off, and why `ssh` is not started when its
settings run a command.
