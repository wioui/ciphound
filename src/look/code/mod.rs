//! Code: Python, JavaScript, TypeScript and Go. Only clear settings.
//!
//! The file is parsed, so a name in a comment or in a text never counts: only a call or a setting.

mod go;
mod javascript;
mod libraries;
mod python;
mod words;

use std::path::Path;

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_language::SupportLang;

use crate::model::{NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Use};

type Node<'a> = ast_grep_core::Node<'a, StrDoc<SupportLang>>;

/// A larger file is made by a program, and parsing it costs too much.
const LARGEST: usize = 1 << 20;
/// Enough to know what to change, and a hostile file cannot fill the memory.
const MOST: usize = 500;

/// True for a file that `read` knows how to read.
pub fn is_code(path: &Path) -> bool {
    let ending = path.extension().and_then(|ending| ending.to_str());
    matches!(
        ending,
        Some("py" | "pyw" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "go")
    )
}

/// What a file of code uses, or None when it shows nothing. `name` is its path, as it is shown.
pub fn read(name: &str, text: &str) -> Option<Seen> {
    read_as(name, Path::new(name).extension()?.to_str()?, text)
}

/// The same, for a script whose name does not say its language.
pub fn read_as(name: &str, ending: &str, text: &str) -> Option<Seen> {
    let (program, language) = match ending {
        "py" | "pyw" => ("python", SupportLang::Python),
        "js" | "mjs" | "cjs" | "jsx" => ("javascript", SupportLang::JavaScript),
        "ts" | "mts" | "cts" => ("typescript", SupportLang::TypeScript),
        "tsx" => ("typescript", SupportLang::Tsx),
        "go" => ("go", SupportLang::Go),
        _ => return None,
    };
    let mut file = File {
        name,
        uses: Vec::new(),
        not_read: Vec::new(),
        imports: Vec::new(),
        // A word such as "minVersion" is about TLS only in a file that talks of it.
        is_about_tls: ["tls", "https", "ssl"]
            .iter()
            .any(|word| text.contains(word)),
    };
    if text.len() > LARGEST {
        file.not_read.push(NotRead {
            place: Place::file(name, 0),
            what: Subject::File,
            reason: "the file is too large".to_owned(),
            next: "Look at its settings yourself.".to_owned(),
        });
    } else {
        let tree = AstGrep::doc(StrDoc::try_new(text, language).ok()?);
        for node in tree.root().dfs() {
            if file.uses.len() + file.not_read.len() >= MOST {
                break;
            }
            match program {
                "python" => python::read(&node, &mut file),
                "go" => go::read(&node, &mut file),
                _ => javascript::read(&node, &mut file),
            }
        }
    }
    file.tell_imports();
    if file.uses.is_empty() && file.not_read.is_empty() {
        return None;
    }
    Some(Seen {
        origin: Origin::File,
        program: Some(program.to_owned()),
        holder: None,
        service: Service::Other,
        place: Place::file(name, 0),
        greeting: None,
        cuts_browsers: Vec::new(),
        prefers_old: Vec::new(),
        uses: file.uses,
        not_read: file.not_read,
    })
}

/// What one file told, so far.
struct File<'a> {
    name: &'a str,
    uses: Vec<Use>,
    not_read: Vec<NotRead>,
    /// What is imported: told at the end, when no call shows it.
    imports: Vec<Use>,
    is_about_tls: bool,
}

impl File<'_> {
    fn add(&mut self, node: &Node, algorithm: &str, role: Role, written: &str) {
        self.add_as(node, algorithm, role, written, Standing::Written);
    }

    fn add_as(
        &mut self,
        node: &Node,
        algorithm: &str,
        role: Role,
        written: &str,
        standing: Standing,
    ) {
        let place = Place::file(self.name, line(node));
        let is_there = |old: &Use| {
            old.place.line == place.line && old.algorithm == algorithm && old.role == role
        };
        if self.uses.len() >= MOST || self.uses.iter().any(is_there) {
            return;
        }
        self.uses.push(Use {
            algorithm: algorithm.to_owned(),
            written: crate::clean::text(written, 120),
            role,
            place,
            standing,
            certificate: None,
        });
    }

    /// The import of something weak: `import "crypto/rc4"`, `from Crypto.Cipher import ARC4`.
    fn import(&mut self, node: &Node, (algorithm, role): (&'static str, Role), written: &str) {
        if self.imports.len() < MOST {
            self.imports.push(Use {
                algorithm: algorithm.to_owned(),
                written: crate::clean::text(written, 120),
                role,
                place: Place::file(self.name, line(node)),
                standing: Standing::Written,
                certificate: None,
            });
        }
    }

    fn tell_imports(&mut self) {
        for import in std::mem::take(&mut self.imports) {
            // "crypto/des" of Go is for DES and for 3DES.
            let is_shown = |old: &Use| {
                old.role == import.role
                    && (old.algorithm == import.algorithm
                        || old.algorithm == "3DES" && import.algorithm == "DES")
            };
            if !self.uses.iter().any(is_shown) {
                self.uses.push(import);
            }
        }
        self.uses.sort_by_key(|found| found.place.line);
    }

    /// A doubt is never shown as fine.
    fn doubt(&mut self, node: &Node) {
        let next = "Read this line: ciphound cannot follow a variable.";
        self.doubt_of(node, "the value is not on this line".to_owned(), next);
    }

    /// An old version, or a check that is off, that a list, a table, a variable or another function
    /// holds: nothing here shows what is done with it.
    fn named(&mut self, node: &Node, what: &str) {
        let reason = format!("{what} is named there, and nothing shows if it is used");
        self.doubt_of(node, reason, "Look for what gets this value.");
    }

    fn doubt_of(&mut self, node: &Node, reason: String, next: &str) {
        let place = Place::file(self.name, line(node));
        if self.not_read.iter().any(|old| old.place == place) {
            return;
        }
        self.not_read.push(NotRead {
            place,
            what: Subject::File,
            reason,
            next: next.to_owned(),
        });
    }

    /// A hash by its name: "md5" in `hashlib.new("md5")` and in `createHash('md5')`.
    fn hash(&mut self, node: &Node, name: &str, written: &str) {
        let lower = name.to_ascii_lowercase();
        let is_fine = [
            "sha2", "sha3", "sha5", "sha-2", "sha-3", "sha-5", "blake", "shake",
        ]
        .iter()
        .any(|start| lower.starts_with(start));
        match libraries::weak(name.trim_start_matches("RSA-")) {
            Some((algorithm, role)) => self.add(node, algorithm, role, written),
            None if is_fine => {}
            None => self.unknown(node, name),
        }
    }

    fn unknown(&mut self, node: &Node, name: &str) {
        let name = crate::clean::text(name, 40);
        let reason = format!("ciphound does not know the name \"{name}\"");
        self.doubt_of(node, reason, "Look for what it does.");
    }

    /// The first post-quantum group is what a visitor who can do everything gets.
    fn groups(&mut self, node: &Node, names: &[&str], written: &str) {
        let known: Vec<&str> = names.iter().filter_map(|name| words::group(name)).collect();
        let chosen = known.iter().position(|name| name.contains("MLKEM"));
        for (index, name) in known.iter().enumerate() {
            let standing = match index == chosen.unwrap_or(0) {
                true => Standing::Chosen,
                false => Standing::Written,
            };
            self.add_as(node, name, Role::KeyExchange, written, standing);
        }
    }

    fn ciphers(&mut self, node: &Node, list: &str, written: &str) {
        for name in words::weak_ciphers(list) {
            self.add(node, name, Role::Encryption, written);
        }
    }

    fn token(&mut self, node: &Node, name: &str, written: &str) {
        if let Some((algorithm, role)) = words::token(name) {
            self.add(node, algorithm, role, written);
        }
    }

    /// An RSA key, with the size that `value` gives.
    fn rsa(&mut self, node: &Node, value: Option<Node>, written: &str) {
        match value.and_then(|value| number(&value)) {
            Some(bits) => self.add(node, &format!("RSA-{bits}"), Role::Signature, written),
            None => self.doubt(node),
        }
    }
}

fn line(node: &Node) -> usize {
    node.start_pos().line() + 1
}

fn kind_is(node: &Node, kind: &str) -> bool {
    node.kind() == kind
}

/// The arguments or the elements, without the comments.
fn parts<'a>(node: &Node<'a>) -> Vec<Node<'a>> {
    let parts = node.named_children();
    parts.filter(|part| part.kind() != "comment").collect()
}

fn arguments<'a>(call: &Node<'a>) -> Vec<Node<'a>> {
    let arguments = call.field("arguments");
    arguments.map(|list| parts(&list)).unwrap_or_default()
}

/// The inside of a text that is written whole: no variable in it.
fn literal(node: &Node) -> Option<String> {
    let kinds = [
        "string",
        "template_string",
        "interpreted_string_literal",
        "raw_string_literal",
    ];
    let is_text = kinds.iter().any(|kind| kind_is(node, kind));
    let has_variable = parts(node)
        .iter()
        .any(|part| kind_is(part, "interpolation") || kind_is(part, "template_substitution"));
    if !is_text || has_variable {
        return None;
    }
    let text = node.text();
    let text = text.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    Some(text.trim_matches(['"', '\'', '`']).to_owned())
}

fn number(node: &Node) -> Option<u32> {
    node.text().replace('_', "").parse().ok()
}

/// A function that only shows or compares what it gets: `assertEqual`, `log.Printf`.
fn only_shows(function: &str) -> bool {
    let name = last(function).to_ascii_lowercase();
    let starts = [
        "assert", "print", "log", "debug", "info", "warn", "error", "format", "sprint",
    ];
    let is_of_test = [
        "assert.", "require.", "t.", "log.", "slog.", "logger.", "logging.", "fmt.",
    ];
    starts.iter().any(|start| name.starts_with(start))
        || is_of_test.iter().any(|start| function.starts_with(start))
        || [
            "str",
            "repr",
            "int",
            "isinstance",
            "getattr",
            "hasattr",
            "expect",
        ]
        .contains(&&*name)
}

/// "ssl.TLSVersion.TLSv1" gives "TLSv1".
fn last(text: &str) -> &str {
    text.rsplit('.').next().unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::State;
    use crate::rules::Rules;

    fn states(name: &str, text: &str) -> Vec<(String, State)> {
        let rules = Rules::load().expect("rules");
        let Some(seen) = read(name, text) else {
            return Vec::new();
        };
        let answers = crate::judge::judge(seen, &rules).answers.into_iter();
        answers.map(|a| (a.found.algorithm, a.state)).collect()
    }

    #[test]
    fn a_name_in_a_comment_or_a_text_is_nothing() {
        for (name, text) in [
            (
                "a.py",
                "# hashlib.md5(x) verify=False\nx = 'ssl.CERT_NONE'\n",
            ),
            (
                "a.js",
                "// createHash('md5')\n/* rejectUnauthorized: false */\nconst a = 'RC4';\n",
            ),
            (
                "a.go",
                "package a\n// md5.New()\nvar a = \"InsecureSkipVerify: true\"\n",
            ),
            ("a.py", "ctx.set_ciphers('HIGH:!RC4:-3DES:!aNULL')\n"),
            ("a.py", "self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)\n"),
        ] {
            assert_eq!(states(name, text), [], "{text}");
        }
    }

    /// The algorithms that are weak, and how many lines are in doubt.
    fn told(name: &str, text: &str) -> (Vec<String>, usize) {
        let doubts = read(name, text).map_or(0, |seen| seen.not_read.len());
        let weak = states(name, text).into_iter();
        let weak = weak.filter(|(_, state)| *state == State::Weak);
        (weak.map(|(name, _)| name).collect(), doubts)
    }

    /// The same setting, as people write it. None of them is silent.
    #[test]
    fn an_old_version_is_told_wherever_it_is_written() {
        for (name, text, weak, doubts) in [
            (
                "a.py",
                "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
                1,
                0,
            ),
            (
                "a.py",
                "import ssl\nc = ssl.SSLContext(\n  ssl.PROTOCOL_TLSv1)\n",
                1,
                0,
            ),
            ("a.py", "import ssl\nV = ssl.PROTOCOL_TLSv1\n", 1, 0),
            (
                "a.py",
                "from ssl import PROTOCOL_TLSv1\nf(v=PROTOCOL_TLSv1)\n",
                1,
                0,
            ),
            (
                "a.py",
                "import ssl\ndef f(v=ssl.PROTOCOL_TLSv1):\n  pass\n",
                1,
                0,
            ),
            (
                "a.py",
                "import ssl\ndef f(v: int = ssl.PROTOCOL_TLSv1):\n  pass\n",
                1,
                0,
            ),
            ("a.py", "import ssl\nO = {'v': ssl.PROTOCOL_TLSv1}\n", 0, 1),
            ("a.py", "import ssl\nO = [ssl.TLSVersion.TLSv1]\n", 0, 1),
            (
                "a.py",
                "import ssl\ndef f():\n  return ssl.PROTOCOL_TLSv1\n",
                0,
                1,
            ),
            (
                "a.py",
                "import ssl\nv = ssl.PROTOCOL_TLSv1 if old else ssl.PROTOCOL_TLS\n",
                0,
                1,
            ),
            ("a.py", "import ssl\nmake(ssl.PROTOCOL_TLSv1)\n", 0, 1),
            ("a.py", "import ssl\nc.options &= ~ssl.OP_NO_TLSv1\n", 0, 1),
            ("a.py", "import ssl\nc.options |= ssl.OP_NO_TLSv1\n", 0, 0),
            (
                "a.py",
                "import ssl\nif v == ssl.PROTOCOL_TLSv1:\n  pass\n",
                0,
                0,
            ),
            ("a.py", "import ssl\nprint(ssl.PROTOCOL_TLSv1)\n", 0, 0),
            (
                "a.py",
                "import ssl\nN = {ssl.PROTOCOL_TLSv1: 'old'}\n",
                0,
                0,
            ),
            ("a.js", "tls.connect({ minVersion: 'TLSv1' });\n", 1, 0),
            ("a.js", "tls.DEFAULT_MIN_VERSION = 'TLSv1';\n", 1, 0),
            (
                "a.js",
                "tls.connect({ secureProtocol: 'TLSv1_client_method' });\n",
                1,
                0,
            ),
            (
                "a.js",
                "tls.connect({ secureProtocol: 'TLS_method' });\n",
                0,
                0,
            ),
            ("a.js", "tls.connect({ minVersion: 'TLS1' });\n", 0, 1),
            ("a.js", "tls.connect({ minVersion: OLD });\n", 0, 1),
            ("a.js", "const app = { minVersion: '4.2' };\n", 0, 0),
            (
                "a.go",
                "package a\nvar c = tls.Config{MinVersion: tls.VersionTLS10}\n",
                1,
                0,
            ),
            (
                "a.go",
                "package a\nfunc f() { c.MinVersion = tls.VersionTLS10 }\n",
                1,
                0,
            ),
            ("a.go", "package a\nvar v uint16 = tls.VersionTLS10\n", 0, 1),
            ("a.go", "package a\nconst v = tls.VersionTLS10\n", 0, 1),
            (
                "a.go",
                "package a\nfunc f() { v := tls.VersionTLS10; g(v) }\n",
                0,
                1,
            ),
            (
                "a.go",
                "package a\nfunc f() uint16 { return tls.VersionTLS10 }\n",
                0,
                1,
            ),
            (
                "a.go",
                "package a\nvar t = map[string]uint16{\"1.0\": tls.VersionTLS10}\n",
                0,
                1,
            ),
            (
                "a.go",
                "package a\nvar t = []uint16{tls.VersionTLS10}\n",
                0,
                1,
            ),
            (
                "a.go",
                "package a\nfunc f() { set(tls.VersionTLS10) }\n",
                0,
                1,
            ),
            (
                "a.go",
                "package a\nvar t = map[uint16]string{tls.VersionTLS10: \"1.0\"}\n",
                0,
                0,
            ),
            (
                "a.go",
                "package a\nfunc f() bool { return v < tls.VersionTLS10 }\n",
                0,
                0,
            ),
            (
                "a.go",
                "package a\nfunc f() { switch v { case tls.VersionTLS10: g() } }\n",
                0,
                0,
            ),
            (
                "a.go",
                "package a\nfunc f() { fmt.Println(tls.VersionTLS10) }\n",
                0,
                0,
            ),
        ] {
            let (found, unsure) = told(name, text);
            let expected = vec!["TLS 1.0".to_owned(); weak];
            assert_eq!((found, unsure), (expected, doubts), "{text}");
        }
    }

    #[test]
    fn a_check_that_is_off_is_told_wherever_it_is_written() {
        for (name, text, weak, doubts) in [
            ("a.py", "requests.get(u, verify=False)\n", 1, 0),
            ("a.py", "requests.get(u, verify=V)\n", 0, 1),
            ("a.py", "requests.get(u, verify=not DEV)\n", 0, 1),
            ("a.py", "requests.get(u, verify=config['check'])\n", 0, 1),
            ("a.py", "requests.get(u, verify='/etc/ca.pem')\n", 0, 0),
            ("a.py", "requests.get(u, verify=certifi.where())\n", 0, 0),
            ("a.py", "requests.get(u, verify=True)\n", 0, 0),
            ("a.py", "Elasticsearch(u, verify_certs=False)\n", 1, 0),
            ("a.py", "aiohttp.TCPConnector(verify_ssl=False)\n", 1, 0),
            ("a.py", "aiohttp.TCPConnector(ssl=False)\n", 1, 0),
            ("a.py", "connect(ssl=False)\n", 0, 0),
            ("a.py", "urllib3.PoolManager(cert_reqs='CERT_NONE')\n", 1, 0),
            ("a.py", "O = {'cert_reqs': ssl.CERT_NONE}\n", 0, 1),
            ("a.py", "ssl.x()\nc.check_hostname = STRICT\n", 0, 1),
            (
                "a.js",
                "https.request({ rejectUnauthorized: false });\n",
                1,
                0,
            ),
            (
                "a.js",
                "https.request({ rejectUnauthorized: !isDev });\n",
                0,
                1,
            ),
            (
                "a.js",
                "https.request({ rejectUnauthorized: true });\n",
                0,
                0,
            ),
            ("a.js", "request({ strictSSL: false });\n", 1, 0),
            (
                "a.go",
                "package a\nvar c = tls.Config{InsecureSkipVerify: true}\n",
                1,
                0,
            ),
            (
                "a.go",
                "package a\nvar c = tls.Config{InsecureSkipVerify: dev}\n",
                0,
                1,
            ),
        ] {
            let (found, unsure) = told(name, text);
            assert_eq!((found.len(), unsure), (weak, doubts), "{text}");
        }
    }

    #[test]
    fn a_hash_is_listed_and_a_check_that_is_off_is_weak() {
        let found = states("a.py", "hashlib.md5(key)\nrequests.get(u, verify=False)\n");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "MD5");
        assert_ne!(found[0].1, State::Weak);
        assert_eq!(found[1], ("anonymous".to_owned(), State::Weak));
    }

    #[test]
    fn an_import_is_a_use() {
        use State::{CantTell, Weak};
        for (name, text, expected) in [
            // The import of the review, and other ways to write the same.
            (
                "a.go",
                "package a\nimport \"crypto/rc4\"\n",
                vec![("RC4", Weak)],
            ),
            (
                "a.go",
                "package a\nimport (\n\"fmt\"\nd \"crypto/des\"\n_ \"golang.org/x/crypto/md4\"\n)\n",
                vec![("DES", Weak), ("MD4", Weak)],
            ),
            (
                "a.go",
                "package a\nimport \"crypto/des\"\nfunc f() { des.NewTripleDESCipher(k) }\n",
                vec![("3DES", Weak)],
            ),
            (
                "a.go",
                "package a\nimport \"crypto/sha1\"\nfunc f() { hmac.New(sha1.New, k) }\n",
                vec![("SHA-1", CantTell)],
            ),
            (
                "a.py",
                "from Crypto.Cipher import ARC4, DES3 as D\n",
                vec![("RC4", Weak), ("3DES", Weak)],
            ),
            (
                "a.py",
                "from Crypto.Cipher import ARC4\nc = ARC4.new(k)\n",
                vec![("RC4", Weak)],
            ),
            (
                "a.py",
                "import Cryptodome.Cipher.DES\nfrom hashlib import md5\n",
                vec![("DES", Weak), ("MD5", CantTell)],
            ),
            (
                "a.py",
                "from cryptography.hazmat.primitives.ciphers import algorithms, Cipher\n\
                 c = Cipher(algorithms.TripleDES(k), None)\nh = hashes.SHA1()\n",
                vec![("3DES", Weak), ("SHA-1", CantTell)],
            ),
            (
                "a.js",
                "const md5 = require('md5');\nimport { RC4 } from 'crypto-js';\n",
                vec![("MD5", CantTell), ("RC4", Weak)],
            ),
            (
                "a.ts",
                "import CryptoJS from 'crypto-js';\nCryptoJS.TripleDES.encrypt(m, k);\n",
                vec![("3DES", Weak)],
            ),
            (
                "a.js",
                "crypto.createCipheriv('bf-cbc', k, iv)\n",
                vec![("Blowfish", Weak)],
            ),
        ] {
            let expected: Vec<(String, State)> = expected
                .into_iter()
                .map(|(name, state)| (name.to_owned(), state))
                .collect();
            assert_eq!(states(name, text), expected, "{text}");
        }
        for (name, text) in [
            ("a.go", "package a\nimport \"crypto/sha256\"\n"),
            (
                "a.go",
                "package a\nimport \"example.com/us/des\"\nvar a = des.Us\n",
            ),
            ("a.py", "from .models import DES, MD5\nimport design\n"),
            (
                "a.js",
                "import md5 from './md5';\nimport { sha256 } from 'crypto-js';\n",
            ),
        ] {
            assert_eq!(states(name, text), [], "{text}");
        }
    }

    #[test]
    fn a_name_that_nobody_knows_is_a_doubt() {
        for (name, text) in [
            ("a.js", "crypto.createCipheriv('gost89', k, iv)\n"),
            ("a.js", "crypto.createHash('whirlpool')\n"),
            ("a.py", "hashlib.new('whirlpool')\n"),
        ] {
            let seen = read(name, text).expect("seen");
            assert!(seen.not_read[0].reason.contains("does not know"), "{text}");
        }
    }

    #[test]
    fn a_size_in_a_variable_is_a_doubt() {
        for (name, text) in [
            (
                "a.py",
                "rsa.generate_private_key(public_exponent=65537, key_size=bits)\n",
            ),
            (
                "a.ts",
                "generateKeyPairSync('rsa', { modulusLength: bits })\n",
            ),
            (
                "a.go",
                "package a\nfunc f() { rsa.GenerateKey(rand.Reader, bits) }\n",
            ),
        ] {
            let seen = read(name, text).expect("seen");
            assert_eq!((seen.uses.len(), seen.not_read.len()), (0, 1), "{text}");
        }
    }

    #[test]
    fn a_secret_is_never_shown() {
        let secret = "hunter2";
        for (name, text) in [
            (
                "a.js",
                "crypto.generateKeyPairSync('rsa', { modulusLength: 1024, \
                 privateKeyEncoding: { cipher: 'aes-256-cbc', passphrase: 'hunter2' } })\n\
                 crypto.generateKeyPair('ec', { passphrase: 'hunter2', namedCurve: 'P-256' })\n\
                 crypto.createCipheriv('des-ede3-cbc', 'hunter2', iv)\n\
                 crypto.createHash('md5').update('hunter2')\n\
                 jwt.sign('hunter2', 'hunter2', { algorithm: 'HS256' })\n",
            ),
            (
                "a.py",
                "hashlib.md5(b'hunter2')\n\
                 jwt.encode({'a': 'hunter2'}, 'hunter2', algorithm='HS256')\n\
                 requests.get('https://a.example', auth=('me', 'hunter2'), verify=False)\n",
            ),
            (
                "a.go",
                "package a\nfunc f() { md5.Sum([]byte(\"hunter2\"))\n\
                 jwt.NewWithClaims(jwt.SigningMethodHS256, \"hunter2\") }\n",
            ),
        ] {
            let seen = read(name, text).expect("seen");
            assert!(seen.uses.len() >= 2, "{name}: {:?}", seen.uses);
            for found in &seen.uses {
                assert!(!found.written.contains(secret), "{name}: {}", found.written);
            }
        }
    }

    #[test]
    fn each_language() {
        for (name, text, expected) in [
            (
                "a.py",
                "ctx.minimum_version = ssl.TLSVersion.TLSv1\n\
                 ctx.set_ciphers('RC4-SHA:DES-CBC3-SHA')\n\
                 jwt.encode(p, k, algorithm='HS256')\n\
                 rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
                "TLS 1.0, RC4, 3DES, SHA-256, RSA-1024",
            ),
            (
                "a.js",
                "tls.connect({ minVersion: 'TLSv1.1', ecdhCurve: 'prime256v1:X25519' });\n\
                 process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n\
                 crypto.createHash('sha1');\n\
                 jwt.sign(p, k, { algorithm: 'ES384' });\n",
                "TLS 1.1, P-256, X25519, anonymous, SHA-1, P-384",
            ),
            (
                "a.go",
                "package a\nfunc f() {\n\
                 c := &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true,\n\
                 CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}\n\
                 jwt.NewWithClaims(jwt.SigningMethodRS256, claims)\n\
                 ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n}\n",
                "TLS 1.0, anonymous, RC4, RSA, RSA, P-256",
            ),
        ] {
            let found: Vec<String> = states(name, text).into_iter().map(|a| a.0).collect();
            assert_eq!(found.join(", "), expected, "{name}");
        }
    }
}
