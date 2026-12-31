# CBOM, profiles and the HTML report

A CBOM is the list of the cryptography that something uses. ciphound reads the CBOM of another
tool, and writes its own. The format is [CycloneDX](https://cyclonedx.org/capabilities/cbom/), in
JSON.

## Read a CBOM

```sh
ciphound cbom.json                      # what it holds, with the states and the dates
ciphound cbom.json --all                # every use
ciphound without rsa cbom.json          # what stops without RSA
ciphound cbom.json --fail-on weak       # for CI
```

- CycloneDX 1.6 and 1.7, from CBOMkit, cdxgen, Trivy and others.
- A file is a CBOM when it is JSON that names this format: `"bomFormat": "CycloneDX"`. The name
  of the file does not count.
- Each entry of the type `cryptographic-asset` becomes a use: an algorithm, a protocol and its
  cipher suites, a certificate, a key. The nested ones are read too.
- A certificate has the same answer as at the site or in the file: ciphound judges it with the same rules.
  A CBOM of another tool does not say if a public authority signed it. When that can change the answer,
  such as for a P-256 authority, it is `can't tell`: ask the site.
- The value of a key can be a secret: it is never read.
- These uses have the standing `said`: another tool says it, and ciphound did not see it.
- The place is the first one that the entry names, with its line. If it names none, the place is
  the CBOM.
- An entry that ciphound does not know is `can't tell`, with its name. The first screen counts
  them:

```
$ ciphound other.cbom.json

  other.cbom.json                                                   can't tell

  Read          2 entries of a CBOM: 1 use, 1 can't tell

  Can't tell    other.cbom.json: ciphound does not know "ElGamal-SHA256"

  Everything: --all. Rules of 29 December 2026
```

Then the same rules give the states and the dates, as for a server. `--all` shows each use, its
state and its proof.

A CBOM does not say which setting to change, so ciphound gives no change for it. The first line says
the worst state that it found, and `Found` names what is weak, what stops and what is readable later:

```
$ ciphound project.cbom.json

  project.cbom.json                                                 weak today

  Read          25 entries of ciphound: 25 uses, 0 can't tell
  Found         weak today: 3DES, RC4, SHA-1, TLS 1.0 and 3 others
  26 Dec 2036   The certificate ends

  Everything: --all. Rules of 29 December 2026
```

A CBOM larger than 8 MB is refused, and so is a file that is not JSON. After 50,000 components,
the rest is counted as not read.

## Write a CBOM

```sh
ciphound example.com --cbom -o cbom.json
ciphound ./code --cbom=1.6 -o cbom.json
ciphound --cbom -o this-machine.json
```

`--cbom` writes CycloneDX 1.7, and `--cbom=1.6` the older one.

- One component for an algorithm in a role, such as `crypto/key-exchange/x25519`. Its
  `evidence.occurrences` say where: a port, or a file and its line. At most 50 places for one
  component.
- A certificate has a component of its own. Its name holds a part of a fingerprint, so that no
  tool joins two certificates.
- Old and new reference fields are both written for a certificate: some viewers only read the old
  ones.
- A hybrid group keeps its exact name, `X25519MLKEM768`, and the level of its post-quantum part.
- `nistQuantumSecurityLevel` is 0 for RSA and elliptic curves. When the level is not known, it is
  left out: 0 does not mean "not checked".
- The same uses give the same file, except the serial number and the date.

### What ciphound adds

What CycloneDX has no field for goes in `properties`, with the prefix `ciphound:`.

| Property | Value |
|---|---|
| `ciphound:state` | `weak`, `stops`, `readable_later`, `plan`, `cant_tell` or `fine`. The worst of the places of this component. |
| `ciphound:standing` | `chosen`, `offered`, `written` or `said`. |
| `ciphound:role`, `ciphound:public`, `ciphound:root` | For a certificate: its role, if it leads to an authority of the public web, and if nobody else signed it. With them, ciphound says the same when it reads its CBOM again. |
| `ciphound:why` | The reason, in one sentence. Not there for `fine`, and for `stops`: there, see `ciphound:stops` and `ciphound:source`. |
| `ciphound:stops` | The day somebody refuses it, such as `2027-03-15`. One property for each day. |
| `ciphound:source` | A link that proves it. One property for each link. |

This component is in [tests/saved/project.cbom.json](../tests/saved/project.cbom.json):

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/signature/ed25519",
  "name": "Ed25519",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "signature",
      "ellipticCurve": "other/Ed25519",
      "nistQuantumSecurityLevel": 0
    }
  },
  "evidence": {
    "occurrences": [
      {
        "location": "deploy/sshd_config",
        "line": 5
      }
    ]
  },
  "properties": [
    {
      "name": "ciphound:state",
      "value": "plan"
    },
    {
      "name": "ciphound:standing",
      "value": "written"
    },
    {
      "name": "ciphound:why",
      "value": "A large quantum computer breaks it. Nothing refuses it yet."
    },
    {
      "name": "ciphound:source",
      "value": "https://csrc.nist.gov/pubs/ir/8547/final"
    }
  ]
}
```

The fixes are not in the CBOM. They are in [`--json`](json.md).

ciphound reads its own CBOM again: `ciphound cbom.json`.

## Profiles

```sh
ciphound example.com --profile nist
ciphound ./code --profile eu
```

A profile answers one question: what does not match these rules? Each line names the rule, its
date and its link.

```
$ ciphound tests/project --profile nist

  tests/project                                         38 changes, 1 not read

  1  weak today: TLS 1.0 is still accepted                             test it
     Where    app/client.py:9
     Change   Let Python choose the version: write this constant instead:
                ssl.PROTOCOL_TLS_CLIENT
     Undo     Put the old line back
     Check    ciphound tests/project

  Read          18 files: 5 of code, 1 certificate, 1 of Caddy and 11 of other
                kinds
  NIST          Does not match NIST SP 800-131A: SHA-1, RSA-1024 and 3DES, in
                5 places. https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
                Does not match NIST timelines (deprecated): X25519, P-256 and
                Ed25519, in 11 places.
                https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition
                Does not match NIST timelines (disallowed) after 31 December
                2027: X25519, P-256 and Ed25519, in 11 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
                Does not match NIST timelines (deprecated) after 31 December
                2028: RSA-1024, RSA, DH-2048 and RSA-2048, in 14 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
                Does not match NIST timelines (disallowed) after 31 December
                2032: RSA-1024, RSA, DH-2048 and RSA-2048, in 14 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
  26 Dec 2036   The certificate of shop.example ends. It is in
                certs/shop.example.crt:1

  +37 more changes: --all. Rules of 29 December 2026
```

```
  NIST          Does not match NIST SP 800-131A: SHA-1, RSA-1024 and 3DES, in
                5 places. https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
                Does not match NIST timelines (deprecated): X25519, P-256 and
                Ed25519, in 11 places.
                https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition
                Does not match NIST timelines (disallowed) after 31 December
                2027: X25519, P-256 and Ed25519, in 11 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
                Does not match NIST timelines (deprecated) after 31 December
                2028: RSA-1024, RSA, DH-2048 and RSA-2048, in 14 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
                Does not match NIST timelines (disallowed) after 31 December
                2032: RSA-1024, RSA, DH-2048 and RSA-2048, in 14 places.
                https://csrc.nist.gov/projects/crypto-transitions/timelines
```

| Profile | The rules |
|---|---|
| `nist` | NIST SP 800-131A, for what is refused already. The [timelines of NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) of 30 December 2026, that replace the dates of IR 8547. P-256, Ed25519 and the other curves under 384 bits: deprecated now, disallowed after 2027. RSA, Diffie-Hellman and the larger curves: deprecated after 2028, disallowed after 2032. |
| `eu` | The Agreed Cryptographic Mechanisms of the ECCG, version 3.0, and the roadmap of the EU for post-quantum: high-risk uses after 2030, medium-risk uses after 2035. This is a summary by ciphound, not an official list. |
| `cnsa2` | CNSA 2.0, for the national security systems of the United States: new acquisitions after 2026, all these systems after 2031. |

- ciphound never says that a company is "compliant": a program sees only a part of it. When
  nothing is against a profile, it says so in these words: "Nothing that ciphound saw is against
  the NIST rules. It sees only a part of what you have."
- The screen shows the first six lines. `--json` has every one, in
  [`mismatches`](json.md#mismatches).
- A profile never changes the exit code. For CI, use [`--fail-on`](ci.md).
- The rules are data files, in [rules/profiles](../rules/profiles). Each one has its link and the
  day somebody read it.

## The HTML report

```sh
ciphound example.com --html -o report.html
ciphound ./code --html --profile eu -o report.html
```

One file that loads nothing: no script, no picture, no font, and the style is inside. It can go to
a colleague or to a customer as it is, and it prints well.

It holds what the screen holds with `--all`: what to change, what is exposed, what was not read,
the next dates, every use, and the profile when you ask for one. Each text that comes from a
server, a certificate or a file is written as text, never as HTML.
