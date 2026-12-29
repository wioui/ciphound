//! What to change in a file of code.

use crate::model::{Answer, Fix, Judged, Kind, Risk, Role, State, Steps};
use crate::report::words;
use crate::rules::Rules;

/// The names that `look::code` gives to `Seen.program`.
pub const LANGUAGES: [&str; 4] = ["python", "javascript", "typescript", "go"];

/// The changes for one file of code: one for each line that holds something weak.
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
    lines.into_iter().filter_map(of).collect()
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
        (Role::Encryption, _) => {
            draft.title = format!("{name} is still accepted");
            draft.say = "write ECDHE with AES-GCM or ChaCha20 instead";
        }
        (Role::KeyExchange, _) if found.written.starts_with("TLS_RSA_") => {
            draft.title = "the RSA key exchange is still accepted".to_owned();
            draft.say = "write ECDHE suites instead";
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
}
