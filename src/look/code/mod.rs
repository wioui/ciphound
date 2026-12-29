//! Code: Python, JavaScript, TypeScript and Go. Only clear settings.
//!
//! The file is parsed, so a name in a comment or in a text never counts: only a call or a setting.

mod go;
mod javascript;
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
        Some("py" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "go")
    )
}

/// What a file of code uses, or None when it shows nothing. `name` is its path, as it is shown.
pub fn read(name: &str, text: &str) -> Option<Seen> {
    let ending = Path::new(name).extension()?.to_str()?;
    let (program, language) = match ending {
        "py" => ("python", SupportLang::Python),
        "js" | "mjs" | "cjs" | "jsx" => ("javascript", SupportLang::JavaScript),
        "ts" => ("typescript", SupportLang::TypeScript),
        "tsx" => ("typescript", SupportLang::Tsx),
        "go" => ("go", SupportLang::Go),
        _ => return None,
    };
    let mut file = File {
        name,
        uses: Vec::new(),
        not_read: Vec::new(),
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
        rsa_for_browsers: Vec::new(),
        uses: file.uses,
        not_read: file.not_read,
    })
}

/// What one file told, so far.
struct File<'a> {
    name: &'a str,
    uses: Vec<Use>,
    not_read: Vec<NotRead>,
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

    /// A doubt is never shown as fine.
    fn doubt(&mut self, node: &Node) {
        let place = Place::file(self.name, line(node));
        if self.not_read.iter().any(|old| old.place == place) {
            return;
        }
        self.not_read.push(NotRead {
            place,
            what: Subject::File,
            reason: "the value is not on this line".to_owned(),
            next: "Read this line: ciphound cannot follow a variable.".to_owned(),
        });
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

    #[test]
    fn a_hash_is_listed_and_a_check_that_is_off_is_weak() {
        let found = states("a.py", "hashlib.md5(key)\nrequests.get(u, verify=False)\n");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "MD5");
        assert_ne!(found[0].1, State::Weak);
        assert_eq!(found[1], ("anonymous".to_owned(), State::Weak));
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
