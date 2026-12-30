# Changelog

## 0.1.1 (30 December 2026)

What the first testers found.

**Do not open the archive of 0.1.0 as root in a folder of the system.** It holds its own folder, `.`, with
the rights and the owner of a temporary one. `sudo tar -xzf ... -C /usr/local/bin` closes
`/usr/local/bin` to the other users, and gives it and the program to the user number 1001. If you did
it:

```sh
sudo chown 0:0 /usr/local/bin /usr/local/bin/ciphound
sudo chmod 755 /usr/local/bin
```

The archives now hold one folder, `ciphound-0.1.1-SYSTEM`, that belongs to root.

SSH:

- The new lines for `sshd_config` are whole lists, made from what the server offers. The lines of 0.1.0
  started with `-` or `^`, which change the default list of OpenSSH: on a server with a shorter list, they
  accepted more than before. If you used one, look at your lists with `sshd -T`.
- After the change, `sshd -T` shows the lists that the server will use.

What was not said:

- `nothing to change` is only on the screen when everything that counts was read, and nothing is weak,
  stops or is readable later. With changes, the first line also counts what was not read.
- A certificate that ended is `weak today`, and `--fail-on weak` fails for it.
- `lock --check` fails when something that counts could not be read.
- A certificate in a file gets its fix: a short key, SHA-1, one that ended or ends soon.
- Files in Java, Kotlin, Scala, C#, Ruby, PHP, C, C++, Rust and Swift are counted as not read.

Dates:

- GitHub refuses `diffie-hellman-group-exchange-sha256` and the SHA-1 signature `ssh-rsa` from 13 January
  2027, and AWS a new certificate with a P-256 key over ACME from 6 January 2027.
- New public certificates last 100 days at most from 15 March 2027: it is in the dates of a site whose
  certificate lasts longer.
- The fix for 15 March 2027 names the authority to leave, and gives the command of certbot, acme.sh or
  Caddy.

Also:

- Below the folder that you name, tests are skipped, and counted.
- When nothing shows which web server answers, the change says "If it is nginx", and names the others.
- The first screen follows the height of the terminal.
- What is found in code is called experimental in the documents.

## 0.1.0 (30 December 2026)

First version.

- Answers "what does it use, and what stops working next?" for a server: its site and its SSH.
- Asks the tools and the services of this machine: `ssh`, `git`, `curl`, `python3`, `node` and
  `openssl`.
- Reads the files of a project: the settings of nginx, Apache, HAProxy, Caddy, Traefik, Envoy,
  Kubernetes, OpenSSH, OpenSSL, Java and Terraform, certificates, and code in Python, JavaScript,
  TypeScript and Go.
- Reads the CBOM of another tool, and writes its own: CycloneDX 1.6 and 1.7.
- `without` tries what stops working without an algorithm.
- `lock` writes `cbom.lock`, the cryptography of a project. `lock --check` fails in CI on a new
  use, and a GitHub Action runs it.
- The key exchange RSA and the old Diffie-Hellman of TLS 1.2 are `weak today` where a connection gets
  them, or could. Where only old clients can still use them, with 2048 bits or more, they are
  `readable later`, and the title says it.
- Says when a site has only the old Diffie-Hellman, that Chrome and Firefox refuse.
- Each fix comes whole: where, the change, how to undo it, how to check it.
- In the JSON, each use says with `post_quantum` if the algorithm is post-quantum.
- `--json`, `--html`, `--cbom`, `--profile eu`, `nist` or `cnsa2`, and `--fail-on`.
- Errors in JSON and a skill, for coding agents.
- Compared with `openssl` and `ssh-keyscan` on 40 servers: [docs/accuracy.md](docs/accuracy.md) has
  the numbers.
- One program for Linux and macOS, written in Rust.
