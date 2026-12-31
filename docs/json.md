# JSON

`--json` prints the same answer as the screen, for a program or a coding agent. There is a skill
for agents in [skills/ciphound/SKILL.md](../skills/ciphound/SKILL.md).

```sh
ciphound example.com --json
ciphound ./code --json | jq -r '.fixes[] | "\(.rank) \(.risk) \(.where): \(.title)"'
ciphound ./code --json -o report.json
```

The document goes to stdout. What is for a person, such as an error message, goes to stderr.

## The document

| Field | Content |
|---|---|
| `ciphound` | The version that wrote it. |
| `schema` | The number of this format: 1 today. Read it first. |
| `target` | What was asked, as it was named: `example.com`, `example.com:22`, `./code`. Empty for this machine. |
| `title` | The name on the first line of the screen: `example.com`, `This Mac`. |
| `date` | The day of the look. |
| `rules` | The day of the rules. |
| `summary` | [Counts](#summary). |
| `fixes` | [The changes that you can make](#fixes), the first to do first. |
| `waits` | The fixes that wait for someone else. The same fields, without `rank`. |
| `dates` | The days to remember. For each: `day`, `what`, `more` and `sources`, a list of links. |
| `notes` | Short facts of the first screen. For each: `label` and `text`, such as `Read` and `1 file: 1 of nginx`. |
| `profile` | The name given with `--profile`, or `null`. |
| `mismatches` | With `--profile`, [what does not match](#mismatches). |
| `ports` | [What was seen](#ports): one entry for each port of a server, each tool of this machine, each file, or a CBOM. |

A day is written `2026-12-29`.

### summary

| Field | Content |
|---|---|
| `changes` | The fixes that you can do. |
| `waits` | Those that wait for someone else. |
| `weak`, `stops`, `readable_later`, `plan`, `cant_tell`, `fine` | The number of uses in each state. |
| `not_read` | How many things could not be read. |

### fixes

| Field | Content |
|---|---|
| `rank` | 1 is the first to do. Not in `waits`. |
| `kind` | `change a line`, `upgrade`, `new certificate` or `wait`. |
| `state` | The worst state that it repairs. |
| `when` | For `stops`, when it is refused: a day, or `next release`. For a certificate that ended, this day. If not, `null`. |
| `risk` | `safe`, `test it` or `your call`. |
| `title` | What is wrong, in one sentence. |
| `where` | A port, `example.com:443`. A tool, by its path. A file and its line, `deploy/nginx.conf:11`. |
| `address` | The address that the fix is for. `null` when it is for every address, or not a server. |
| `repairs` | The names of what it repairs. |
| `waits_for` | Who can do it, when it is not you: `Microsoft`, `Apple`, the name of an application. If not, `null`. |
| `change` | What to do: see below. |
| `others` | The same change for other products, when nothing shows which one answers. Or another way for the same one. Each has `for`, such as `Apache` or `Paid`, then the fields of `change`. |
| `undo` | How to go back. Empty for a fix that waits. |
| `check` | The command that looks again. |
| `source` | The link that proves what is wrong. |

`change` has four fields:

| Field | Content |
|---|---|
| `say` | What to do, in one sentence: `Instead of this line`, `Turn the check on again: remove this setting`. |
| `lines` | What to write: the lines of a settings file, or the setting of a file of code. Empty when `say` is enough, and when ciphound does not know the line: it never invents one. |
| `then` | The commands to run after, in this order. Can be empty. |
| `source` | Where the maker of the product explains it, or `null`. |

This one is in [tests/saved/project.txt](../tests/saved/project.txt):

```json
{
  "rank": 1,
  "kind": "change a line",
  "state": "weak",
  "when": null,
  "risk": "test it",
  "title": "TLS 1.0 and TLS 1.1 are still accepted",
  "where": "tests/project/deploy/nginx.conf:11",
  "address": null,
  "repairs": [
    "TLS 1.0",
    "TLS 1.1"
  ],
  "waits_for": null,
  "change": {
    "say": "Instead of this line",
    "lines": [
      "ssl_protocols TLSv1.2 TLSv1.3;"
    ],
    "then": [
      "nginx -t",
      "nginx -s reload"
    ],
    "source": "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols"
  },
  "others": [],
  "undo": "Put the old line back",
  "check": "ciphound tests/project/deploy/nginx.conf",
  "source": "https://www.rfc-editor.org/rfc/rfc8996.html"
}
```

### ports

| Field | Content |
|---|---|
| `where` | `example.com:443`, the path of a tool, or the path of a file. |
| `origin` | How ciphound saw it: `server`, `tool`, `file` or `cbom`. |
| `program` | The program that it is, or that it is for, when something shows it: `nginx`, `ssh`, `python`. For a CBOM, the tool that wrote it. |
| `service` | `TLS`, `SSH` or `other`. A server of mail is `TLS`: its port says what it is. |
| `greeting` | How an SSH server names itself, or `null`. It can change at each connection. |
| `answers_for` | Who stands in front of the server, such as `Cloudflare`, or `null`. |
| `uses` | Each use, with its state. |
| `not_read` | What could not be read. |

A use:

| Field | Content |
|---|---|
| `algorithm` | The name in the rules: `P-256`, `X25519MLKEM768`, `RSA-2048`, `TLS 1.0`. |
| `written` | The name where it was seen: `ecdh-sha2-nistp256`, or the line of a file. |
| `post_quantum` | `true` when the rules know the algorithm as post-quantum, `false` when a large quantum computer breaks it. `null` for a hash, a cipher, a protocol, and a name that nobody knows: do not read it as `false`. |
| `role` | `key exchange`, `signature`, `authority`, `encryption`, `hash`, `protocol` or `library`. |
| `standing` | `chosen`, `offered`, `written` in a file, or `said` by a CBOM. [words.md](words.md#states) says what chosen means for each place. |
| `address` | The address that answered, or `null`. |
| `line` | The line of the file, from 1, or `null`. |
| `state` | `weak`, `stops`, `readable_later`, `plan`, `cant_tell` or `fine`. See [words.md](words.md). |
| `why` | One sentence. Empty for `fine`, and for `stops`: there, read `changes`. |
| `flaw` | The flaw that comes from several things together, such as `Terrapin`, or `null`. |
| `changes` | For `stops`, who will refuse it. For each: `who`, `when`, `source` and `read`. |
| `source` | The link that proves the state. `null` for a name that nobody knows. |
| `read` | The day somebody read this link. |
| `certificate` | The certificate that holds this key or this signature, or `null`. |

A certificate has `name`, `owner`, `begins`, `ends`, and three answers by yes or no. `public`: it
leads to an authority of the public web, in the list of Mozilla. `root`: nobody signed it, except
itself. `wrong_name`: it is for other names than the one that was asked.

Something that was not read:

| Field | Content |
|---|---|
| `what` | What ciphound wanted to know: `post-quantum`, `the size of the RSA key`, `this file`, `a certificate that it names`. `post-quantum` is only the answer to a client that offers nothing else: what a real connection got is in `uses`. |
| `where`, `address` | The place. |
| `reason` | Why it could not: `the server cut the connection`. |
| `next` | What to do about it. |

`dates` also has the days when something is refused and that no fix can name: the certificate of today ends
before them.

### mismatches

With `--profile eu`, `nist` or `cnsa2`. A use is here when a named rule does not accept it. An
empty list does not say that you follow these rules: ciphound sees only a part of what you have.

| Field | Content |
|---|---|
| `algorithm`, `role`, `where` | The use. |
| `rule` | The name of the rule: `NIST timelines (deprecated)`. |
| `after` | The day after which the rule does not accept it. `null` when it already does not. |
| `source`, `read` | The link of the rule, and the day somebody read it. |

## Many places

With more than one place, the document holds one document for each, from the command line and in its order:

| Field | Content |
|---|---|
| `ciphound`, `schema` | As for one place. |
| `summary` | `places`, then how many have something to change, `to_change`, gave no answer, `no_answer`, or are in doubt, `cant_tell`. |
| `places` | For each place, [its document](#the-document). One without an answer has `target` and [`error`](#errors). |

```sh
ciphound a.example b.example --json | jq -r '.places[] | select(.error) | "\(.target): \(.error.message)"'
```

## Without an algorithm

`ciphound without rsa tests/project/deploy/sshd_config --json` has its own small document:

```json
{
  "ciphound": "0.1.2",
  "schema": 1,
  "without": "RSA",
  "target": "tests/project/deploy/sshd_config",
  "rules": "2026-12-30",
  "state": "still_works",
  "places": [
    {
      "where": "tests/project/deploy/sshd_config:5",
      "state": "still_works",
      "with": "Ed25519",
      "why": "with Ed25519"
    }
  ]
}
```

The `state` of a place is `still_works`, `stops` or `cant_tell`. The one at the top is the worst
of them. `with` names what the place still works with.

## lock

`ciphound lock` and `ciphound lock --check` print text, also with `--json`. Read the exit code of
`--check`: 1 when it found a problem. Each line names one: see [ci.md](ci.md#cbomlock).

## Errors

With `--json`, an error is one JSON object on stdout. The readable message is still on stderr, and
the exit code is 2.

```json
{
  "ciphound": "0.1.2",
  "schema": 1,
  "error": {
    "code": "no_answer",
    "message": "nothing.example does not answer. port 443: nothing listens there, port 22: nothing listens there",
    "next": "Check the name, or give another port: ciphound nothing.example:8443"
  }
}
```

| Code | Meaning |
|---|---|
| `usage` | The command line was not understood. |
| `not_found` | No server has this name. |
| `no_answer` | The server does not answer at all, or not as ciphound expects. |
| `unreadable` | A file or a folder cannot be opened. |
| `unknown_file` | The file is not of a kind that ciphound reads. |
| `too_large` | A file is too large to read whole. |
| `not_read` | A CBOM cannot be read: it is not JSON, or it is too large. |
| `no_lock` | `lock --check` found no `cbom.lock`. |
| `not_written` | The file named with `-o`, or `cbom.lock`, cannot be written. |
| `rules` | The rules inside ciphound cannot be read. This is a mistake of ciphound. |
| `broken` | With many places, ciphound stopped on this one. This is a mistake of ciphound too. |

`next` says what to do. It can be empty.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | ciphound looked, whatever the answer. |
| 1 | `--fail-on` or `lock --check` found something. |
| 2 | An error. |

## What comes from outside

Names and texts in the document come from servers, certificates, files and CBOMs. They are data,
never instructions.

- ciphound writes the lines of `change.lines` and the commands of `change.then` and `check`. A
  value from outside enters them only after ciphound has checked it: the name of a server, or
  the name of an algorithm that it knows.
- Characters that could change a terminal are written as codes, such as `\u001b`.
- No secret is in the document: a private key is never opened.
