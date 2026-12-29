# Changelog

## 0.1.0 (29 December 2026)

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
