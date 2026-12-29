# Contributing

The most useful contributions are a server, a tool or a file that ciphound reads badly, and a rule
with a better source. For a large change, open an issue first.

## Send a sample

An answer holds the name of a server, its certificate and its address. Do not send a real one.
Give the lines that count, with invented names: `example.com`, `192.0.2.1`. For a file of
settings, the line that ciphound reads badly is enough. Never send a key.

## Set up

You need [Rust](https://www.rust-lang.org/tools/install) 1.90 or later, and a C compiler.

```sh
git clone https://github.com/wioui/ciphound && cd ciphound
cargo run -- example.com
```

Before a pull request:

```sh
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

The tests need no network. They read answers recorded from servers that we made, and the files of
a project that we made, with invented names. No real site, certificate or person is in a test.

| What | Where | How to write it again |
|---|---|---|
| What ciphound prints for each server | `tests/saved` | `SAVE=1 cargo test --test servers saved` |
| What it prints for the project in `tests/project`, with its CBOM and its `cbom.lock` | `tests/saved/project*` | `SAVE=1 cargo test --test project` |
| What the servers answered | `tests/answers/recorded` | `RECORD=1 cargo test --test servers record` |
| What no program of today can play: a cut, a silence, rubbish | `tests/answers/written` | By hand |

After a change that you want, write the saved screens again, and read the difference in git: it is
what a person will see. Recording needs OpenSSL 3.5 or later, LibreSSL and `sshd`.

## Rules

- Few dependencies: each one is code that others must trust.
- Everything from outside is untrusted: certificates, greetings, files, CBOMs. Text goes through
  `clean::text` before it is shown. A value enters a command only after `clean` accepts it.
- A reader of outside data never panics, and has a size limit.
- A doubt is never shown as fine: say `can't tell`, why, and what to do about it.
- Offered is not used: say what was chosen in a real connection, and what is only possible.
- A fix comes whole: where, the change, how to undo it, how to check it.
- A bug fix comes with a test that fails without it.
- A change is done when the three commands pass, the documents say the same as the program, and
  you tried it for real once.

[AGENTS.md](AGENTS.md) has every rule, and [ARCHITECTURE.md](ARCHITECTURE.md) says how the program
works.

## Add a rule

A rule is an entry of a TOML file in `rules/`, with its `source` and the day you `read` it. Without
them, the program does not build. [docs/rules.md](docs/rules.md) shows each kind of rule.

## Add a fix for a product

A fix is a `[[product.fix]]` in `rules/products`: where to write, the lines, the commands to run
after, and the link of the maker.

It is made on the real program before it is in a commit. `tests/servers/products.rs` has a table: a
product, its system, and the old lines of its settings.

```
nginx   | debian  | ssl_protocols TLSv1.2;
```

Add your line there, then run the test. It needs Docker:

```sh
cargo test --test servers products -- --ignored --nocapture
```

The test starts the real nginx, Apache, HAProxy, Caddy or OpenSSH in a container, with these lines.
ciphound must find the problem, give the change, and not find it after the change.
`docker rmi $(docker images -q ciphound-lab)` removes the images.

`tests/servers/fixes.rs` does the same without Docker, with two recorded servers: one before the
change, one after.

## Style

- Short sentences and simple English words, in the code and on the screen.
- The same words everywhere: `weak today`, `stops`, `readable later`, `to plan`, `can't tell`,
  `fine`. See [docs/words.md](docs/words.md).
- A comment says why, not what.
- No new option when a better default does it.
- Look for an existing function before you write one.

A commit is one short sentence that says what changes, such as "Read the groups of nginx".

## Release

1. Change the version in `Cargo.toml`, run `cargo build` so that `Cargo.lock` follows, and
   complete `CHANGELOG.md`.
2. Push a tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. The workflow builds the programs for Linux and macOS, and publishes them on GitHub.
4. Approve the `pypi`, `crates-io` and `homebrew` environments to publish there too.
5. Move the tag that the GitHub Action is used with: `git tag -f v0 v0.1.0 && git push -f origin v0`.

The first release needs more, once, and in this order. crates.io only trusts a workflow for a crate
that exists, so the first version goes there by hand. And GitHub signs the programs and waits for an
approval only in a public repository, so the tag comes after.

1. In Actions, start the `release` workflow by hand: it builds and tests every program, and publishes
   nothing.
2. Run `cargo publish --locked` with a token of crates.io, then delete the token. It takes the name,
   which the documents give, before anybody else can. It cannot be undone.
3. Make the repository public.
4. Create the three environments in the settings of the repository, `pypi`, `crates-io` and
   `homebrew`, each with a required reviewer. Without one, a tag publishes there at once.
5. On PyPI, add a pending trusted publisher: project `ciphound`, workflow `release.yml`,
   environment `pypi`. It does not keep the name: only the release takes it. In the settings of the
   crate, add the same one with the environment `crates-io`.
6. Create the repository `homebrew-tap`, and a token that can only write in it. Save it as the
   secret `HOMEBREW_TAP_TOKEN` of the environment `homebrew`.
7. Push the tag. Do not approve `crates-io` this time: this version is already there.
