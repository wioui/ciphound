# Changelog

## Not released yet

- `--profile nist` has the dates that NIST gave on 30 December 2026, instead of 2030 and 2035. P-256, Ed25519
  and the other curves under 384 bits are deprecated now, and disallowed after 2027. RSA, Diffie-Hellman and
  the larger curves are deprecated after 2028, and disallowed after 2032. DSA is disallowed already.
- The first page of the website asks if a site is ready for post-quantum, and "What stops next" also has the
  dates of NIST. The page `/about` is gone.

## 0.1.2 (30 December 2026)

Nothing is skipped in silence:

- A file that names cryptography and that ciphound does not read is `can't tell`: another language, a shell
  script, a Dockerfile, a kind of settings that it does not know. The line `Read` counts the others.
- A site of nginx is read whatever its name, such as `sites-available/shop.example.com`. So is a template.
- What a file includes is read, and `can't tell` when it is not in the folder. So is a link that leaves the
  folder.
- `vendor`, `target`, `dist` and `build` are left out only when git ignores them.
- The files of tests are read apart: the screen says what is weak in them, and does not count it. A folder
  `test` next to `prod`, or in `overlays`, is read as the others.
- `.ciphoundignore` has the names of the files to leave out.

One certificate, one answer:

- A certificate in a file or in a CBOM has the same dates and the same changes as at its site, with the root
  of the public web above it. It is read in PEM and in DER, whatever the name of its file.
- A public key alone, an SSH key and the prime of Diffie-Hellman are judged by their size.
- The CBOM that ciphound writes gives the same answer when ciphound reads it.

`cbom.lock` can accept a doubt: a `[[doubt]]` with a reason, `accepted`, and a day, `until`. Without both,
`lock --check` fails. The version of the file is still 1. **After the update, run `ciphound lock` once:** it
writes the doubts that 0.1.1 did not see. The tag `v0` of the GitHub Action goes from 0.1.0 to this
version, so a project that uses it has to do the same.

Code:

- The import of a weak algorithm is a use, such as `crypto/rc4` or `from Crypto.Cipher import ARC4`.
- An old version of TLS in a default argument, a variable, a table or a list is told, and so are
  `tls.DEFAULT_MIN_VERSION`, `TLSv1_client_method`, `verify_certs=False`, `strictSSL: false` and others. A
  check that a variable turns on or off is `can't tell`.

New:

- Many places in one run: `ciphound a.example b.example`, or `xargs ciphound < servers.txt`. The worst comes
  first, and one without an answer hides no other.
- Servers of mail: the ports 25, 465, 587, 143, 993, 110 and 995, with STARTTLS. The change is for Postfix
  and Dovecot, and the dates of browsers are not for them.

Dates:

- A date when something is refused is always on the first screen, whatever its height. It is there also when
  the certificate of today ends before it.
- From 15 January 2027, Apple forbids new certificates signed by a P-256 authority.
- From 13 January 2027, GitHub refuses two old names. ciphound now looks for them in the settings of `ssh`, also
  for `Host github.com` and `Match host`.
- The next `sshd` of OpenSSH turns off X25519 and P-256 alone.

Also:

- `to plan` is now `change one day` on the screen. The JSON still says `plan`.
- A date names its certificate: "The certificate of shop.example ends".
- The change for the ciphers also names `ssl_dhparam` of nginx and `DHParameters` of Apache.
- An SSH on another port than 22 gets the commands for its own file.
- A Red Hat 9 no longer "accepts TLS 1.0" when it begins, then stops: ciphound asks it again as a client that
  wants no signature.
- The first page of the website asks if browsers will still trust a site on 15 March 2027, and the first fact
  of a result answers.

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
