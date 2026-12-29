# Accuracy

Does ciphound say the same as `openssl` and `ssh-keyscan`? We asked 40 servers with all of them, on
29 December 2026, and counted.

| Servers | Same | In doubt | Different |
|---|---|---|---|
| 22 known servers | 202 | 12 | 0 |
| 18 servers made to be bad | 236 | 3 | 2 |

- **Same**: ciphound and the reference gave the same answer.
- **In doubt**: ciphound said `can't tell`, and the reference got no connection. It is not a
  mistake, and it is not a success: so it has its own count.
- **Different**: each one is [below](#the-two-differences), with its reason.

It is a small test, on one day, from one place. It shows that ciphound reads these servers as the
reference does. It does not give a percentage for the whole web, and a large part of ciphound was
[never measured](#what-was-never-measured).

## With what

| Program | Version | For |
|---|---|---|
| ciphound | 0.1.0, before its release, at the commit `a73e349` | |
| OpenSSL | 3.5.10 | What a browser gets, the certificates, post-quantum, the old key exchanges |
| LibreSSL | 3.3.6, the one of macOS 27.3 | TLS 1.0 and TLS 1.1, 3DES, RC4: OpenSSL forgot them |
| OpenSSH | 10.6p2 | `ssh-keyscan -vv`, for the lists of SSH |

Each server gets ordinary connections only, never a login. The reference asks the address that
ciphound used.

Several machines can answer at one address, and not the same way. So a server with a difference is
asked up to six times, and the difference counts only when each look has one. This could hide a
mistake that comes only from time to time. Here, 3 servers were asked more than once. 2 of them are
[below](#the-two-differences). The other one is a known server: its first look had a difference, and
its second look had none. We did not keep what it was.

## What is compared

| What is compared | Known: same | In doubt | Different | Bad: same | In doubt | Different |
|---|---|---|---|---|---|---|
| The version of TLS | 10 | 0 | 0 | 11 | 0 | 0 |
| The key exchange | 10 | 0 | 0 | 10 | 0 | 1 |
| A browser is refused | 0 | 0 | 0 | 7 | 0 | 0 |
| The chain of certificates | 10 | 0 | 0 | 11 | 0 | 1 |
| A certificate that is not trusted | 0 | 0 | 0 | 6 | 0 | 0 |
| The key of each certificate | 29 | 0 | 0 | 39 | 0 | 0 |
| The signature of each certificate | 23 | 0 | 0 | 35 | 0 | 0 |
| Is there post-quantum? | 8 | 2 | 0 | 0 | 0 | 0 |
| Is TLS 1.2 accepted? | 10 | 0 | 0 | 18 | 0 | 0 |
| Is TLS 1.1 accepted? | 8 | 2 | 0 | 17 | 1 | 0 |
| Is TLS 1.0 accepted? | 8 | 2 | 0 | 16 | 2 | 0 |
| Is a weak cipher accepted? | 7 | 3 | 0 | 18 | 0 | 0 |
| Is the key exchange RSA accepted? | 9 | 1 | 0 | 18 | 0 | 0 |
| Is the old Diffie-Hellman accepted? | 8 | 2 | 0 | 18 | 0 | 0 |
| The size of its prime | 1 | 0 | 0 | 12 | 0 | 0 |
| SSH: the key exchanges | 14 | 0 | 0 | 0 | 0 | 0 |
| SSH: the host keys | 14 | 0 | 0 | 0 | 0 | 0 |
| SSH: the ciphers and the hashes | 14 | 0 | 0 | 0 | 0 | 0 |
| SSH: the post-quantum exchange that `ssh` gets | 8 | 0 | 0 | 0 | 0 | 0 |
| SSH: Terrapin is repaired | 11 | 0 | 0 | 0 | 0 | 0 |
| **All** | **202** | **12** | **0** | **236** | **3** | **2** |

Only facts are compared. That something is weak, or stops on a day, comes from the
[rules](rules.md): each one has a link to read, and no program to compare it with.

"A browser is refused" is counted when one of the two says it. The version and the key exchange are
then not compared.

**An earlier version of this page compared one row with itself.** For "a browser is refused", the
answer of ciphound was partly read from the one of openssl. A server with only TLS 1.0 or TLS 1.1 was
then the same, whatever ciphound said. Now each side answers alone, and the whole test was done again.
No other row had this mistake. But the answer of ciphound chose which certificates were compared, and
now openssl chooses them. The offer of a browser has no Diffie-Hellman any more, as in Chrome and
Firefox.

## The two differences

1. **A server without encryption, its chain of certificates.** openssl took a connection without a
   certificate, so it had none to show. ciphound asked for one too, and read it. Both are right.
2. **A server with only the key exchange RSA, its name.** openssl does not print a name for it.
   ciphound says RSA-2048, the key of the certificate.

Earlier looks found two mistakes of ciphound. Both are repaired, with a test, and the counts above are
the ones after the repairs:

- An old certificate wrote its name in an alphabet that ciphound did not read, and ciphound showed the
  name of a department instead.
- A server had only the old Diffie-Hellman, and ciphound did not say that Chrome and Firefox refuse it.

## What was never measured

- **Folders and code.** We wanted to read 20 public repositories by hand, and compare. It is not
  done. ciphound can miss a use there, or name one that is not used.
- **This machine.** What `ciphound` says of `ssh`, `git`, `curl` and the services of a computer has
  tests, and no comparison.
- **The changes for Cloudflare, CloudFront and AWS.** They come from the documentation of each one,
  and nobody tried them on a real account. The ones for nginx, Apache, HAProxy, Caddy and OpenSSH were
  made on the real programs, in containers.
- **The CBOM of other tools**, and the profiles.
- **The signature of a root**: ciphound does not show it, because nobody checks it. Nor a
  certificate that a server sends and that is not a part of the chain.
- **Terrapin on a server that did not repair it**: `ssh-keyscan` does not say it.

The website uses the same program, and only looks at TLS on port 443. The part about SSH, 61 of the
202, is not about it.

## The servers

The 22 known ones: github.com, gitlab.com, www.google.com, www.apple.com, www.microsoft.com,
dev.azure.com, aws.amazon.com, www.cloudflare.com, login.microsoftonline.com and www.openssl.org.
For SSH only: bitbucket.org, codeberg.org, git.sr.ht, ssh.dev.azure.com, vs-ssh.visualstudio.com,
two regions of AWS CodeCommit, git.code.sf.net, git.savannah.gnu.org, git.launchpad.net,
aur.archlinux.org and gitee.com. We chose them because many people know them: it is not a sample of
the web. This page does not say which one accepts what: these answers change, so ask again.

The 18 others are the ones of [badssl.com](https://badssl.com), a site made to test programs like
this one. Two more sites are ours. They had 30 answers that are the same and none that is different,
and they are not in the counts.

## Do it again

```sh
cargo build --release
python3 -I tools/accuracy.py target/release/ciphound
python3 -I tools/accuracy.py target/release/ciphound --bad
python3 -I tools/accuracy.py target/release/ciphound example.com
```

It needs Python, OpenSSL 3.5 or later, LibreSSL and OpenSSH. `OPENSSL` and `LIBRESSL` give the paths
of the first two. It prints each answer, then the counts. The answers of the servers change with time,
so your numbers can be others.

You found a difference that is a mistake of ciphound? Open an issue with it: it is worth more than
the ones that are the same.
