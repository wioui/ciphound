//! What to change in a file of code.

use jiff::civil::date;

use crate::model::{Answer, Fix, Judged, Kind, Risk, Role, Source, Standing, State, Steps};
use crate::report::words;
use crate::rules::Rules;

/// The names that `look::code` gives to `Seen.program`.
pub const LANGUAGES: [&str; 4] = ["python", "javascript", "typescript", "go"];

const GO: &str = "https://go.dev/doc/go1.24#cryptotlspkgcryptotls";
/// "The default TLS supported groups list has been changed to include and prefer hybrid PQC KEM
/// groups."
const OPENSSL: &str = "https://openssl-library.org/news/openssl-3.5-notes/";

/// The changes for one file of code: one for each line that holds something weak, and one for
/// each list of curves that leaves post-quantum out.
pub fn fixes(port: &Judged, _rules: &Rules) -> Vec<Fix> {
    let language = port.seen.program.as_deref().unwrap_or_default();
    let mut lines: Vec<usize> = Vec::new();
    let weak = || port.answers.iter().filter(|it| it.state == State::Weak);
    for answer in weak() {
        if !lines.contains(&answer.found.place.line) {
            lines.push(answer.found.place.line);
        }
    }
    let of = |line: usize| {
        let answers: Vec<&Answer> = weak().filter(|it| it.found.place.line == line).collect();
        fix(&answers, language)
    };
    let mut fixes: Vec<Fix> = lines.iter().copied().filter_map(of).collect();
    let later = port
        .answers
        .iter()
        .filter(|it| it.state == State::ReadableLater && it.found.standing == Standing::Chosen);
    for first in later.filter(|it| !lines.contains(&it.found.place.line)) {
        fixes.push(curves(first, port, language));
    }
    fixes
}

/// A list of curves in the code hides the post-quantum that the library has by itself.
fn curves(first: &Answer, port: &Judged, language: &str) -> Fix {
    let line = first.found.place.line;
    let on_line = port
        .answers
        .iter()
        .filter(|it| it.found.place.line == line && it.found.role == Role::KeyExchange);
    let mut names: Vec<String> = Vec::new();
    for answer in on_line {
        if !names.contains(&answer.found.algorithm) {
            names.push(answer.found.algorithm.clone());
        }
    }
    let (say, url) = match language {
        "go" => (
            "Remove this setting: Go 1.24 or later then puts post-quantum first",
            GO,
        ),
        "python" => (
            "Remove this call: Python then has the list of its OpenSSL, with post-quantum from 3.5",
            OPENSSL,
        ),
        _ => (
            "Remove this setting: Node then has the list of its OpenSSL, with post-quantum from 3.5",
            OPENSSL,
        ),
    };
    let source = Some(Source {
        url: url.to_owned(),
        read: date(2026, 12, 29),
    });
    Fix {
        kind: Kind::ChangeLine,
        state: State::ReadableLater,
        when: None,
        risk: Risk::Test,
        title: format!(
            "this line allows only {}: no post-quantum",
            words::a_few(&names, 3)
        ),
        repairs: names,
        place: first.found.place.clone(),
        holder: None,
        change: Steps {
            say: say.to_owned(),
            source: source.clone(),
            ..Steps::default()
        },
        others: Vec::new(),
        undo: "Put the old line back".to_owned(),
        source: first.source.clone().or(source),
    }
}

/// What to say about one answer.
struct Draft {
    title: String,
    say: &'static str,
    lines: Vec<String>,
    risk: Risk,
}

fn draft(answer: &Answer, language: &str) -> Draft {
    let found = &answer.found;
    let name = found.algorithm.as_str();
    let mut draft = Draft {
        title: format!("{name} is used"),
        say: "write another one instead",
        lines: Vec::new(),
        risk: Risk::Test,
    };
    match (found.role, name) {
        (Role::Protocol, _) => {
            draft.title = format!("{name} is still accepted");
            draft.say = "ask for TLS 1.2 at least";
            let written = &found.written;
            // A highest version has to be raised or removed: no line to copy is certain.
            if ["maximum_version", "maxVersion", "MaxVersion"]
                .iter()
                .any(|word| written.contains(word))
            {
                draft.say = "remove this highest version, or raise it to TLS 1.2 at least";
            } else if written.contains("PROTOCOL_") {
                // The old constants of Python fix one version.
                draft.say = "let Python choose the version: write this constant instead";
                draft.lines.push("ssl.PROTOCOL_TLS_CLIENT".to_owned());
            } else if written.contains("_method") || written.contains("secureProtocol") {
                draft.say = "remove secureProtocol, and ask for TLS 1.2 at least";
                draft.lines.push("minVersion: 'TLSv1.2'".to_owned());
            } else {
                draft.lines.push(
                    match language {
                        "python" => "ssl.TLSVersion.TLSv1_2",
                        "go" => "MinVersion: tls.VersionTLS12",
                        _ => "minVersion: 'TLSv1.2'",
                    }
                    .to_owned(),
                );
            }
        }
        (Role::Signature, "anonymous") => {
            // Only a token says "none".
            if found.written.contains("alg") || found.written.contains("SigningMethodNone") {
                draft.title = "a token without a signature is accepted".to_owned();
                draft.say = "sign the token, and refuse \"none\"";
            } else {
                draft.title = "the certificate of the server is not checked".to_owned();
                draft.say = "turn the check on again: remove this setting";
                if is_test(&found.place.host) {
                    draft.risk = Risk::Ask;
                }
            }
        }
        (Role::Encryption, _) if is_list(&found.written) => {
            draft.title = format!("{name} is still accepted");
            draft.say = "keep only suites with ECDHE, and AES-GCM or ChaCha20";
        }
        (Role::Encryption, _) => {
            draft.say = "encrypt with AES-256-GCM or ChaCha20-Poly1305. What is already encrypted \
                         needs the old one once more, to be read";
            draft.risk = Risk::Ask;
        }
        (Role::Hash, _) => {
            draft.say = "use SHA-256. What is already stored with the old one has to be made again";
            draft.risk = Risk::Ask;
        }
        (Role::KeyExchange, _) if found.written.starts_with("TLS_RSA_") => {
            draft.title = "the key exchange RSA is still accepted".to_owned();
            draft.say = "keep only suites with ECDHE, and AES-GCM or ChaCha20";
        }
        (Role::Signature, "DSA") => {
            draft.title = "a DSA key is made".to_owned();
            draft.say = "make an Ed25519 key instead";
        }
        (_, _) => {
            if let Some(bits) = name.strip_prefix("RSA-") {
                draft.title = format!("an RSA key of {bits} bits is made");
                draft.say = "make it 2048 bits or more";
            }
        }
    }
    draft
}

/// A list of ciphers of TLS, and not the call that encrypts something.
fn is_list(written: &str) -> bool {
    written.starts_with("TLS_")
        || [
            "set_ciphers(",
            "ciphers:",
            "ciphers =",
            "ciphers'",
            "ciphers\"",
        ]
        .iter()
        .any(|word| written.contains(word))
}

fn is_test(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.split(['/', '\\', '.', '_', '-'])
        .any(|word| matches!(word, "test" | "tests" | "spec" | "__tests__"))
}

/// One line can hold several things: they are one change.
fn fix(answers: &[&Answer], language: &str) -> Option<Fix> {
    let first = answers.first()?;
    let mut titles: Vec<String> = Vec::new();
    let mut says: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut repairs: Vec<String> = Vec::new();
    let mut risk = Risk::Test;
    for answer in answers {
        let draft = draft(answer, language);
        let say = words::sentence(draft.say);
        if !titles.contains(&draft.title) {
            titles.push(draft.title);
        }
        if !says.contains(&say) {
            says.push(say);
        }
        for line in draft.lines {
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        if !repairs.contains(&answer.found.algorithm) {
            repairs.push(answer.found.algorithm.clone());
        }
        risk = risk.max(draft.risk);
    }
    let mut place = first.found.place.clone();
    place.address = None;
    Some(Fix {
        kind: Kind::ChangeLine,
        state: State::Weak,
        when: None,
        risk,
        title: titles.join("; "),
        repairs,
        place,
        holder: None,
        change: Steps {
            say: says.join(". "),
            lines,
            then: Vec::new(),
            source: None,
        },
        others: Vec::new(),
        undo: "Put the old line back".to_owned(),
        source: first.source.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_change_for_each_weak_line() {
        let rules = Rules::load().expect("rules");
        let text = "ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nhashlib.md5(x)\n\
                    requests.get(u, verify=False)\n";
        let seen = crate::look::code::read("tests/a.py", text).expect("seen");
        let found = fixes(&crate::judge::judge(seen, &rules), &rules);
        let short: Vec<_> = found.iter().map(|f| (f.place.line, f.risk)).collect();
        assert_eq!(short, [(1, Risk::Test), (3, Risk::Ask)]);
    }

    #[test]
    fn a_cipher_of_a_list_and_one_that_encrypts() {
        let rules = Rules::load().expect("rules");
        for (name, text, title) in [
            (
                "a.py",
                "ctx.set_ciphers('RC4-SHA')\n",
                "RC4 is still accepted",
            ),
            ("a.py", "from Crypto.Cipher import ARC4\n", "RC4 is used"),
            (
                "a.js",
                "x({ ciphers: 'RC4-SHA' })\n",
                "RC4 is still accepted",
            ),
            (
                "a.js",
                "crypto.createCipheriv('rc4', k, '')\n",
                "RC4 is used",
            ),
            ("a.go", "package a\nimport \"crypto/rc4\"\n", "RC4 is used"),
        ] {
            let seen = crate::look::code::read(name, text).expect("seen");
            let found = fixes(&crate::judge::judge(seen, &rules), &rules);
            assert_eq!(found[0].title, title, "{text}");
        }
    }
}
