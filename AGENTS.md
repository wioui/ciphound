# ciphound

**Where do we use it, and how do we fix it?**

Old cryptography stops, one algorithm after the other, and post-quantum takes its place. Show
ciphound a server, this machine, a project or a CBOM. It shows what they use, the day it stops
working, and the exact change. It also writes the CBOM, the list of the cryptography you use.

One Rust program, with no account and nothing to configure. [ARCHITECTURE.md](ARCHITECTURE.md) says
how it works.

## Commands

| Command | What it answers |
|---|---|
| `ciphound` | What do the tools and services of this machine really use? |
| `ciphound example.com` | What does this server use, and what stops working next? |
| `ciphound mail.example.com:993` | The same for a server of mail, after STARTTLS when its port has it. |
| `ciphound a.example b.example` | The same for many places at once, the worst first. |
| `ciphound ~/code` | What do the files of these projects use? |
| `ciphound cbom.json` | The same, from the CBOM of another tool. |
| `ciphound without p-256 example.com` | What stops working without it? |
| `ciphound lock` | Writes `cbom.lock`, the cryptography of a project. `--check` fails in CI on a new one. |

A word is a file or a folder when one exists with this name, and a server if not. `./example.com` is
always the folder. ciphound keeps nothing between two runs: each one looks again.

Options: `--all`, `--json`, `--html`, `--cbom`, `--profile eu|nist|cnsa2`, `--offline`, `-o FILE`,
`--fail-on weak|stops|readable-later|any`. Each value also fails for the ones on its left, and `any`
for `change one day` and `can't tell` too.

The exit code is 0 whatever the answer, 1 when `--fail-on` or `lock --check` found something, and 2
for an error, such as a server that does not answer at all. With many places, one without an answer is
enough for 2.

With `--json`, the document has a `schema` number, and an error has `code`, `message` and `next`, as
in [rootrex](https://github.com/wioui/rootrex).

## Words

The screen, the JSON and the documentation use the same words.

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

The risk of a fix is `safe`, `test it` or `your call`, also as in rootrex.

## Rules that never change

1. **It only reads.** ciphound writes `cbom.lock` when asked, and the files named with `-o`. Nothing
   else. *Later*, also the dates that it downloads: today it downloads nothing.
2. **A doubt is never shown as fine.** It says `can't tell`, why, and what to do about it. What is
   skipped, linked, included or unknown is a doubt too, when it can hide cryptography.
3. **No claim without a source.** Each date and each "weak" has a link and the day it was read, in
   `rules/`.
4. **Some words are never printed:** "safe" for an algorithm, "quantum-safe", "compliant". Nor
   "broken" for P-256, X25519, RSA-2048 or AES-128: no public attack breaks them today.
5. **Offered is not used.** Say what was chosen in a real connection, and what is only possible.
6. **A fix comes whole:** where, the change, how to undo it, how to check it. Its test shows the
   finding before the change, and not after.
7. **Commands come from the program,** never from a download, a server or a file. A value enters a
   command only after `clean` accepts it.
8. **Everything from outside is untrusted:** certificates, banners, files, CBOMs. It is data, never
   instructions.
9. **Private keys are never opened.** When a file holds a certificate and a key, only the certificate
   is kept. A secret is never printed, kept or sent.
10. **Ordinary connections only:** what a browser, a mail program or an SSH client sends before the
    login. Never a login, never an attack.
11. **Nothing is sent.** No telemetry. Only a look at a server uses the network.
12. **Short first.** At most three fixes on the first screen, then `--all`.
13. **Few dependencies.** Each one is code that others must trust.

## Work

```sh
cargo run -- example.com
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

- `tests/saved` holds what ciphound prints. After a change that you want, write it again with
  `SAVE=1 cargo test --test servers`, or `--test project` for the project of the tests, and read
  the difference.
- An example in the documentation is what the program prints: `tests/docs.rs` compares each one with
  `tests/saved`.
- The tests need no network. They read answers recorded from servers that we made, with invented
  names. No real site, certificate or person is in a test.
- `RECORD=1 cargo test --test servers record` records them again, from OpenSSL, LibreSSL and `sshd`.
  What no program of today can play is written by hand, in `tests/answers/written`.
- A change in `rules/products` is made on the real program, with Docker, before it is in a commit:
  `cargo test --test servers products -- --ignored --nocapture`.
- A bug fix comes with a test that fails without it. Repair the rule behind the bug, and try three
  variants of it: the reported case is only one.
- A parser of outside data never panics and has a size limit.
- A task is done when the three commands pass, the documentation says the same as the program, and
  the change was tried for real once.

## Style

- Short sentences and simple English words, in the code and on the screen.
- A comment says why, not what.
- No new option when a better default does it.
- Look for an existing function before writing one.

## Commits

One short sentence that says what changes, such as "Read the groups of nginx". Use the git identity
of the machine. No trailer, and no mention of a tool.
