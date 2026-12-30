# Rules

ciphound has two parts. One reads a place and returns facts. The other says what they mean. The
second part is data: the TOML files in [rules](../rules), built into the program.

A fact cannot change: the server chose X25519. A rule can: somebody gives a new date. So they are
apart, and each report ends with the day of its rules.

## No claim without a source

Each rule has two fields that the build asks for:

| Field | Content |
|---|---|
| `source` | The link that proves it. It starts with `https://`. |
| `read` | The day somebody read this page. |

A rule without them does not build: `build.rs` refuses it. In CI, a rule that nobody has read again
for 90 days gets a warning on its line.

The best source is the page of the one who decides: a standard, a browser, the maker of a product.

## The files

| File | Content |
|---|---|
| `algorithms.toml` | The names and their other names. What a large quantum computer breaks. What is weak today, and what has to change one day. |
| `changes.toml` | What stops, when, and who said it. How long a new certificate can last. |
| `products/` | OpenSSH, OpenSSL, nginx, Apache, Postfix, Dovecot, Cloudflare, AWS and others: how to recognise them, and the fixes, by version. |
| `profiles/` | What the rules of NIST, the EU and CNSA 2.0 do not accept, and from which day. |

The fixes for the tools of this machine, for a line of a file and for code are not here: they are
sentences of the program, in `src/fix/`.

### A name

```toml
[[algorithm]]
name = "P-256"
also = ["p256", "prime256v1", "secp256r1", "nistp256"]
falls_to_quantum = true
source = "https://csrc.nist.gov/pubs/ir/8547/final"
read = 2026-12-29
```

`also` holds the names that other tools write. `sizes = true` is for a name that is followed by a
size, such as RSA-2048.

### What is weak today

```toml
[[weak]]
algorithms = ["TLS 1.0", "TLS 1.1"]
role = "protocol"
why = "The standard forbids it since 2021."
source = "https://www.rfc-editor.org/rfc/rfc8996.html"
read = 2026-12-29
```

`why` is the sentence of the screen. Two other kinds have the same form:

| Kind | For |
|---|---|
| `[[old]]` | What has to change one day, and that nothing refuses yet. |
| `[[unclear]]` | What is weak or not by what it protects, when nothing shows what that is: MD5 in code. The state is `can't tell`. |

`[[flaw]]` is for what is wrong only when several things are together, such as Terrapin. It has a
`name` and a `why`, and the program looks for it.

Four fields make a rule more exact. `below` is about the size of a key. `written` is about the
name where it was seen, such as `TLS_DHE_RSA_WITH_AES_128_CBC_SHA`. `service` is about where it
was seen: `"TLS"`, `"SSH"`, or `"other"` for a file of code or a CBOM. `signer` is the owner of the
authority that signed the certificate.

### What stops

```toml
[[change]]
who = "Chrome"
when = 2027-03-15
stops = { algorithm = "P-256", role = "authority", only = "public" }
source = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
read = 2026-12-29
```

`when` is a day, or `"next release"`. This file holds names, dates and links, and never a sentence: the
program writes the sentence.

| Field of `stops` | Content |
|---|---|
| `algorithm`, or `written` | The name in the rules. Or the names of the protocol, one or a list: `"diffie-hellman-*"`. |
| `role` | `authority`, `key exchange` or `signature`. |
| `only` | Who is concerned. `public`: a chain that leads to an authority of the public web. `public root`: only the last one of it. `ssh client` and `ssh server`: a side of SSH that has nothing else. `github.com`: this server only. |
| `mail` | `true` when it also counts for a server of mail. The other dates about certificates are for browsers. |

The day from which no authority signs a new certificate with a key is apart, because the certificates of
today go on:

```toml
[[signing]]
who = "Apple"
from = 2027-01-15
algorithm = "P-256"
source = "https://github.com/apple/apple-root-program/blob/main/policy.md#171-ecdsa-p-256-keys-in-ca-certificates"
read = 2026-12-30
```

How long a new certificate can last is there too:

```toml
[[lifetime]]
from = 2027-03-15
days = 100
source = "https://github.com/cabforum/servercert/blob/main/docs/BR.md#632-certificate-operational-periods-and-key-pair-usage-periods"
read = 2026-12-30
```

### A fix

```toml
[[product.fix]]
topics = ["versions", "tls13"]
where = "in the http block of nginx.conf, instead of each ssl_protocols line"
lines = ["ssl_protocols TLSv1.2 TLSv1.3;"]
then = ["nginx -t", "nginx -s reload"]
source = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols"
read = 2026-12-29
```

`lines` goes in the settings, and `then` holds the commands to run after. `from` and `before` say
for which versions the fix is. `risk` is for a fix that is not `test it`, such as `"your call"`.
For SSH, `-` and `^` in a line are done on the list that the server offers, and the line is
printed whole. `system` is the name of another way, for a system such as `"Red Hat"`, or next to a free one:
`"Paid"`. The comments at the top of each file of `products/` explain its `topics`.

A fix holds commands, so it only comes with the program: never from a download, a server or a file.

### A profile

```toml
[[rule]]
name = "NIST SP 800-131A"
algorithms = ["RSA"]
roles = ["key exchange", "signature", "authority"]
below = 2048
source = "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"
read = 2026-12-29
```

`after` is the day after which the rule does not accept it. Without `after`, it already does not.
`below` is about the size of the key.

## What is never a rule

- What one site supports. It changes in days: ask again.
- A grade. A place, a date and a change make people repair. A grade does not.
- A word that nobody can prove: "safe" for an algorithm, "quantum-safe", "compliant". Nor "broken"
  for P-256, X25519, RSA-2048 or AES-128: no public attack breaks them today.

## Propose a change

A date moved, a product has a new option, or a rule is wrong? Open an issue or a pull request.

1. Give the link of the one who decides, and the day you read it.
2. Change the file in `rules/`, with `source` and `read`.
3. Run the tests: `cargo test`. The screens in `tests/saved` show what changes for a person:
   `SAVE=1 cargo test --test servers saved` and `SAVE=1 cargo test --test project` write them
   again, and git shows the difference.
4. For a fix in `rules/products`, try it on the real program first. It needs Docker:
   `cargo test --test servers products -- --ignored --nocapture`. The test makes the change on the
   real nginx, Apache, HAProxy, Caddy, OpenSSH, Postfix and Dovecot: ciphound must find the problem
   before the change, and not after.

You read a source again and nothing changed? Change its `read` day. That is a useful pull request
too.

[CONTRIBUTING.md](../CONTRIBUTING.md) has the rest.
