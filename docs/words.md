# Words

The screen, the JSON and these pages use the same words. The examples come from the screens of our
tests, with invented names.

## States

Each use of cryptography gets one state. This is the order, from the worst.

| On screen | JSON | Meaning |
|---|---|---|
| [weak today](#weak-today) | `weak` | Broken or refused today. |
| [stops on 15 March 2027](#stops) | `stops` | Somebody said that they will refuse it. |
| [readable later](#readable-later) | `readable_later` | The key exchange is not post-quantum. |
| [change one day](#change-one-day) | `plan` | It has to change one day, and nothing refuses it yet. |
| [can't tell](#cant-tell) | `cant_tell` | No answer, not readable, or unknown. |
| [fine](#fine) | `fine` | Nothing known against it. |

**Chosen or offered?** A server can offer many things and choose one. The screen marks what a
real connection got with `(chosen)`. For `readable later`, what is chosen counts, with one more
thing: [the key exchanges of old clients](#readable-later). For `weak today`, offered is enough:
"TLS 1.0 is still accepted".

SSH follows the order of the client. So for an SSH server, `(chosen)` is what the `ssh` of OpenSSH
10.7 gets, with its defaults. An older `ssh` can get another one: 10.7 asks for `ecdh-sha2-nistp384`
before `curve25519-sha256`, and 9.9 does the opposite. In a file of settings, `(chosen)` is the key
exchange that would come first: no connection was made.

### weak today

Broken or refused today: TLS 1.0, RC4, RSA-1024, a SHA-1 signature. Each one has a link that
proves it.

```
                  protocol: TLS 1.1, TLS 1.0
                  The standard forbids it since 2021.
                  https://www.rfc-editor.org/rfc/rfc8996.html
```

**What to do.** Make the change now. In CI: `--fail-on weak`.

**A site that is closed to browsers.** When a server refuses all that a browser of today offers, the
title says `only … is accepted, and browsers refuse it`. For the old Diffie-Hellman of TLS 1.2, the
title names Chrome and Firefox, because each one says it: Chrome
[removed it](https://chromestatus.com/feature/5128908798164992) in its version 53, on a computer, and
Firefox [turned it off](https://www.firefox.com/en-US/firefox/78.0/releasenotes/) in its version 78.
We found no source for Safari, so ciphound does not name it.

### stops

Somebody said that they will refuse it. ciphound says who, when, and gives the link.

```
  stops           authority: P-256 of IT1
                  Chrome, 15 March 2027:
                  https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
                  Edge, 15 March 2027:
                  https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/
                  Firefox, 15 March 2027:
                  https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c
                  Apple, 15 March 2027:
                  https://github.com/apple/apple-root-program/blob/main/policy.md
```

- The day can be a date, or a release: "stops with the next OpenSSH".
- It can be about one server: GitHub refuses `ssh-rsa` from 13 January 2027. In the settings of a client,
  a line counts for GitHub when its `Host` or its `Match` is for it.
- A certificate that ends before the day is renewed before it. So the date is still on the screen: a
  renewal by the same authority would be refused.
- A certificate that ends soon stops too: "stops on 3 January 2027: the certificate ends". When the
  day is over, it is `weak today: the certificate ended`.
- ciphound does not only read the date. It tries it: is there a P-256 authority in the chain? Is
  something left in the lists of SSH without the old Diffie-Hellman?

**What to do.** Make the change before the day. In CI: `--fail-on stops`.

### readable later

The key exchange is not post-quantum: X25519, P-256, RSA or Diffie-Hellman. No public attack
breaks them today. But what is recorded today can be read later, with a large quantum computer.

```
  readable later  key exchange: X25519 (chosen)
                  What is recorded today can be read with a large quantum
                  computer.
                  https://www.rfc-editor.org/rfc/rfc10024.html#section-6
```

**What to do.** Move to a post-quantum key exchange, such as X25519MLKEM768. Recent software
chooses it by itself, so the fix is often an update, or one old line to remove. It counts most
for what must stay secret for years.

**The key exchanges of old clients.** A server can give a good key exchange to every browser of
today, and still accept two old ones of TLS 1.2: RSA, where the key of the certificate encrypts, and
the old Diffie-Hellman, `TLS_DHE_*`. Then only old clients use them, and the title says so:

```
  1  readable later: old clients can still use the key exchange        test it
     RSA-2048
```

[The standard](https://www.rfc-editor.org/rfc/rfc10015.html) forbids both since 2026, and not for the
same reason. With RSA, who gets the key of the server can read what these clients sent before. With
the old Diffie-Hellman, each connection has its own key, so the key of the server does not open the
past. But a large quantum computer can read what is recorded today.

Each one is `weak today`, and not only `readable later`, when:

- a real connection got it;
- TLS 1.3 is off, and nothing shows that the server prefers ECDHE;
- the key of RSA, or the prime of Diffie-Hellman, has less than 2048 bits, or ciphound does not know
  its size;
- it is in a file or in code: nothing there shows what a connection gets.

A Diffie-Hellman without a key for each connection, `TLS_DH_*`, is always `weak today`: it is static,
or nothing proves who the server is. Port 25 is the exception for the second one: between servers of
mail, the sender does not have to check it. SSH has its own rules, and nothing changes for it.

### change one day

It has to change one day, and nothing refuses it yet here: RSA and elliptic curve signatures, a key
exchange that is offered and not chosen, TLS 1.2. When one service said that it will refuse it, the line
names it: GitHub for `diffie-hellman-group-exchange-sha256`, AWS for a new certificate with a P-256 key.

```
  change one day  signature: RSA-2048 of shop.example
                  A large quantum computer breaks it. Nothing refuses it yet.
                  https://csrc.nist.gov/pubs/ir/8547/final
```

**What to do.** Nothing today. Know where it is: `ciphound lock` writes the list, and `--profile`
gives the dates of the rules of NIST, the EU and CNSA 2.0.

### can't tell

No answer, not readable, or unknown. It is never counted as fine. ciphound says why, and what to
do about it.

```
  Can't tell    if it accepts post-quantum when nothing else is offered: the
                server cut the connection
```

With `--all`:

```
  Not read      if cuts-new.example:443 accepts post-quantum when nothing else
                is offered: the server cut the connection
                Look for the list of groups in the settings of the server.
```

- The doubt says only what is really unknown. Here a real connection got X25519, so the key exchange
  is known, and it is not post-quantum. What nobody saw is the answer to a client that offers
  nothing else.
- A name that the rules do not know has the state `cant_tell`.
- So has what is weak or not by what it protects, when nothing shows what that is: MD5 or SHA-1
  in code.
- So has a file that names cryptography and that ciphound does not read, a link that leaves the folder,
  and an include that leads nowhere. [commands.md](commands.md#what-was-not-read) has the list.
- MD5 or SHA-1 that is imported and not called is in doubt too. An import of RC4, 3DES or MD4 is
  `weak today`: nothing protects with them.
- What could not be read at all is in the `not_read` list of the JSON, with `what`, `reason` and
  `next`. The first screen shows under `Can't tell` what can hide a change, and counts the others:
  "2 not read".

```
  can't tell      hash: MD5, line 17
                  It is weak for a signature or a password. For a cache key it
                  does not matter. Nothing here says which.
                  https://www.rfc-editor.org/rfc/rfc6151.html
```

Under `Not read`, the first screen names a certificate that the settings of a server use and that is not in
the folder. It is not a doubt about these files: ask the site.

**What to do.** Do what the line says, then ask again. In CI: `--fail-on any`. For a project, `cbom.lock`
can [accept a doubt](ci.md#accept-a-doubt), with a reason and a day.

### fine

Nothing known against it: TLS 1.3, X25519MLKEM768 for the key exchange, AES-256-GCM. It is not a
promise. ciphound never says that an algorithm is safe: it says what is known today, with the day
of its rules.

## Fixes

A fix comes whole: where, the change, how to undo it, and how to check it.

| On screen | JSON `kind` | Meaning |
|---|---|---|
| [change a line](#change-a-line) | `change a line` | A setting holds it back. |
| [upgrade](#upgrade) | `upgrade` | The version is too old. |
| [new certificate](#new-certificate) | `new certificate` | The certificate has to be made again. |
| [waits for Apple](#waits-for) | `wait` | Only someone else can change it. The name says who. |

The first screen shows at most three fixes, and fewer when the terminal is short. `--all` shows every one, with the commands to run after
the change and the links.

### change a line

```
  1  weak today: TLS 1.0 and TLS 1.1 are still accepted                test it
     Change   Allow only TLS 1.2 and TLS 1.3. If it is nginx, in the http
              block of nginx.conf, instead of each ssl_protocols line:
                ssl_protocols TLSv1.2 TLSv1.3;
     Or       Apache and HAProxy: --all
     Undo     Put the old line back
     Check    ciphound versions.example
```

The line depends on what ciphound knows. In a folder, it knows the file and the line:
`Where    deploy/nginx.conf:11`. For a server, it knows the product from an SSH greeting or from a
provider. With only the answer of a site, it gives the line for nginx, and `--all` adds Apache,
HAProxy and others. It never invents a line.

For the lists of an SSH server, the new line is the list that this server offers, without the names to
remove, or with post-quantum first. It is written whole: with `-` or `^`, OpenSSH changes its default
list, and a server with a shorter one would accept more than before. Such a line is often too long for the
first screen, and must not be cut: `--all` shows it.

### upgrade

```
  1  weak today: SSH is open to the Terrapin flaw                      test it
     Change   Install the updates of the system: they repair it since the
              start of 2024
     Undo     Go back to the old version
     Check    ciphound ssh-terrapin.example
```

A distribution repairs old versions without changing their number. So ciphound says what the
server does, never "vulnerable" from a version number alone.

### new certificate

```
  1  stops on 15 March 2027: Chrome, Edge, Firefox and Apple refuse the   safe
     P-256 key of its authority IT1
     Change   Make a new one, from an authority whose keys are P-384 or RSA,
              and not from IT1, of Invented Trust. With certbot, ask for an
              RSA key, with the name that "certbot certificates" shows:
                certbot renew --cert-name NAME --key-type rsa --force-renewal
     Or       acme.sh and Caddy: --all
     Undo     Keep the old certificate and its key until the check is good
     Check    ciphound p256.example
```

In a folder, the fix names the file and the line of the certificate.

### waits for

```
  git.cloud.example                                stops with the next OpenSSH

  SSH only has the old Diffie-Hellman, and the next ssh turns it off
  Waits for Microsoft. Until then, use HTTPS
```

Only the owner of this server can change it. ciphound names who, and what to use until then. On
your machine, the tools in `/usr/bin` of a Mac wait for Apple, and a service that is a part of an
application waits for this application. In the JSON, these fixes are in `waits`, with the name in
`waits_for`.

## Risks

| Risk | Meaning |
|---|---|
| `safe` | Nothing is expected to stop working. Today: a new certificate, while the old one stays until the check is good. |
| `test it` | Something could stop working, such as an old client. Try it before production. On port 25, a sender that is too old can then come without TLS. |
| `your call` | Only your team knows if it is wanted. Today: a check of certificates that a test turns off, and TLS 1.2 to turn off at Cloudflare, where the way to keep it is paid. |

## Other words

| Word | Meaning |
|---|---|
| use | One algorithm, in one role, in one place. |
| role | `key exchange`, `signature`, `authority`, `encryption`, `hash`, `protocol` or `library`. |
| authority | The one that signed a certificate. Each one of the chain is read. |
| chosen, offered | What a real connection got, and what is only possible. For an SSH server, chosen is what the `ssh` of OpenSSH 10.7 gets. In a file of settings, it is the key exchange that would come first. |
| written | It is in a file: nothing shows that a program uses it. |
| said | Another tool says it, in its CBOM. |
| not read | What ciphound wanted to know and could not, with the reason. |
| rules | The data that says what is weak, what stops and when. Each report ends with their day. See [rules.md](rules.md). |

## Words that ciphound never prints

- "safe" for an algorithm, and "quantum-safe": nobody can promise it.
- "compliant": a program sees only a part of a company.
- "broken" for P-256, X25519, RSA-2048 or AES-128: no public attack breaks them today.
