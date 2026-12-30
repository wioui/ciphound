//! The answer as JSON, for programs and coding agents.
//!
//! ```text
//! {
//!   "ciphound": "0.1.0",             the version that wrote it
//!   "schema": 1,
//!   "target": "example.com",
//!   "date": "2026-12-29",            the day of the look
//!   "rules": "2026-12-29",           the day of the rules
//!   "summary": {
//!     "changes": 2,                  the fixes that you can do
//!     "waits": 0,                    those that wait for someone else
//!     "weak": 3, "stops": 0, "readable_later": 1, "plan": 4, "cant_tell": 0, "fine": 6,
//!     "not_read": 1
//!   },
//!   "fixes": [{
//!     "rank": 1,
//!     "kind": "change a line",       change a line, upgrade, new certificate, wait
//!     "state": "weak",               the worst that it repairs
//!     "when": null,                  "2027-03-15", "next release"
//!     "risk": "test it",             safe, test it, your call
//!     "title": "TLS 1.0 is still accepted",
//!     "where": "example.com:443",
//!     "address": "192.0.2.1",        null when it is for every address
//!     "repairs": ["TLS 1.0"],
//!     "waits_for": null,             the name of who can do it
//!     "change": {"say", "lines": [line], "then": [command], "source"},
//!     "others": [{"for": "Apache", "say", "lines", "then", "source"}],
//!     "undo": "Put the old line back",
//!     "check": "ciphound example.com",
//!     "source": "https://..."        the proof of what is wrong
//!   }],
//!   "waits": [fix, ...],             without a rank
//!   "dates": [{"day", "what", "more", "sources": [link]}],
//!   "tests": {"files": 2, "ports": [port, ...]},  the files of tests: in no count, no fix, no date
//!   "ports": [{
//!     "where": "example.com:443", "service": "TLS", "greeting": null,
//!     "answers_for": "Cloudflare",   who stands in front of the server
//!     "uses": [{
//!       "algorithm": "P-256", "written": "secp256r1",
//!       "post_quantum": false,       true, false, null when the question has no meaning
//!       "role": "key exchange",      key exchange, signature, authority, encryption, hash, protocol
//!       "standing": "chosen",        chosen, offered
//!       "address": "192.0.2.1",
//!       "state": "readable_later", "why": "...", "flaw": null,
//!       "changes": [{"who", "when", "source", "read"}],
//!       "source": "https://...", "read": "2026-12-29",
//!       "certificate": {"name", "owner", "issuer", "issuer_owner", "begins", "ends", "public",
//!                       "root"}
//!     }],
//!     "not_read": [{"what", "where", "address", "reason", "next"}]
//!   }]
//! }
//! ```
//!
//! With an error, there is only "ciphound", "schema" and "error": {"code", "message", "next"}.

use serde_json::{Map, Value, json};

use crate::errors::CiphoundError;
use crate::model::{Answer, Fix, Judged, Kind, Report, State, Steps, When};
use crate::report::words;
use crate::rules::{ProductKind, Rules};
use crate::{VERSION, clean, fix};

pub const SCHEMA: usize = 1;

pub fn to_dict(report: &Report, rules: &Rules) -> Value {
    let (waits, mine): (Vec<&Fix>, Vec<&Fix>) =
        report.fixes.iter().partition(|fix| fix.kind == Kind::Wait);
    let answers = || report.ports.iter().flat_map(|port| &port.answers);
    let not_read = report.ports.iter().map(|port| port.seen.not_read.len());
    let mut summary = Map::new();
    summary.insert("changes".to_owned(), json!(mine.len()));
    summary.insert("waits".to_owned(), json!(waits.len()));
    for state in State::ALL {
        let count = answers().filter(|answer| answer.state == state).count();
        summary.insert(state.key().to_owned(), json!(count));
    }
    summary.insert("not_read".to_owned(), json!(not_read.sum::<usize>()));

    let check = words::check(&report.target);
    let ranked = mine.iter().zip(1..);
    let ranked = ranked.map(|(fix, rank)| fix_dict(fix, Some(rank), &check));
    let events = report.events.iter().map(|event| {
        let sources: Vec<&str> = event.sources.iter().map(|it| it.url.as_str()).collect();
        json!({
            "day": event.day.to_string(),
            "what": event.what,
            "more": event.more,
            "sources": sources,
        })
    });
    let notes = report
        .notes
        .iter()
        .map(|(label, text)| json!({"label": label, "text": text}));
    let mismatches = report.mismatches.iter().map(|it| {
        json!({
            "algorithm": it.algorithm,
            "role": it.role.word(),
            "where": it.place.to_string(),
            "rule": it.rule,
            "after": it.when.map(|day| day.to_string()),
            "source": it.source.url,
            "read": it.source.read.to_string(),
        })
    });
    json!({
        "ciphound": VERSION,
        "schema": SCHEMA,
        "target": report.target,
        "title": report.title,
        "date": report.day.to_string(),
        "rules": report.rules.to_string(),
        "summary": summary,
        "fixes": ranked.collect::<Vec<Value>>(),
        "waits": waits.iter().map(|fix| fix_dict(fix, None, &check)).collect::<Vec<Value>>(),
        "dates": events.collect::<Vec<Value>>(),
        "notes": notes.collect::<Vec<Value>>(),
        "profile": report.profile,
        "mismatches": mismatches.collect::<Vec<Value>>(),
        "tests": {
            "files": report.test_files,
            "ports": report.tests.iter().map(|port| port_dict(port, rules)).collect::<Vec<Value>>(),
        },
        "ports": report.ports.iter().map(|port| port_dict(port, rules)).collect::<Vec<Value>>(),
    })
}

pub fn error_dict(error: &CiphoundError) -> Value {
    json!({
        "ciphound": VERSION,
        "schema": SCHEMA,
        "error": {
            "code": error.code,
            "message": clean::text(&error.message, 2000),
            "next": clean::text(&error.hint, 2000),
        },
    })
}

fn when(when: When) -> String {
    match when {
        When::Day(day) => day.to_string(),
        When::NextRelease => "next release".to_owned(),
    }
}

fn steps_dict(steps: &Steps) -> Map<String, Value> {
    let mut found = Map::new();
    found.insert("say".to_owned(), json!(steps.say));
    found.insert("lines".to_owned(), json!(steps.lines));
    found.insert("then".to_owned(), json!(steps.then));
    let source = steps.source.as_ref().map(|source| &source.url);
    found.insert("source".to_owned(), json!(source));
    found
}

fn fix_dict(fix: &Fix, rank: Option<usize>, check: &str) -> Value {
    let others = fix.others.iter().map(|(name, steps)| {
        let mut other = steps_dict(steps);
        other.shift_insert(0, "for".to_owned(), json!(name));
        Value::Object(other)
    });
    let mut found = Map::new();
    if let Some(rank) = rank {
        found.insert("rank".to_owned(), json!(rank));
    }
    let rest = json!({
        "kind": fix.kind.word(),
        "state": fix.state.key(),
        "when": fix.when.map(when),
        "risk": fix.risk.word(),
        "title": fix.title,
        "where": fix.place.to_string(),
        "address": fix.place.address,
        "repairs": fix.repairs,
        "waits_for": fix.holder,
        "change": steps_dict(&fix.change),
        "others": others.collect::<Vec<Value>>(),
        "undo": fix.undo,
        "check": check,
        "source": fix.source.as_ref().map(|source| &source.url),
    });
    if let Value::Object(rest) = rest {
        found.extend(rest);
    }
    Value::Object(found)
}

fn port_dict(port: &Judged, rules: &Rules) -> Value {
    let product = fix::product(&port.seen, rules);
    let provider = product.filter(|product| product.kind == ProductKind::Provider);
    let not_read = port.seen.not_read.iter().map(|doubt| {
        json!({
            "what": doubt.what.word(),
            "where": doubt.place.to_string(),
            "address": doubt.place.address,
            "reason": doubt.reason,
            "next": doubt.next,
        })
    });
    let uses = port.answers.iter().map(|answer| use_dict(answer, rules));
    json!({
        "where": port.seen.place.to_string(),
        "origin": port.seen.origin.word(),
        "program": port.seen.program,
        "service": port.seen.service.word(),
        "greeting": port.seen.greeting,
        "answers_for": provider.map(|product| &product.name),
        "uses": uses.collect::<Vec<Value>>(),
        "not_read": not_read.collect::<Vec<Value>>(),
    })
}

/// What the rules say of this name. `None` for a hash, a cipher, a protocol and an unknown name:
/// the question has no meaning there, or no answer.
fn post_quantum(algorithm: &str, rules: &Rules) -> Option<bool> {
    let (known, _) = rules.algorithm(algorithm)?;
    match (known.is_post_quantum, known.falls_to_quantum) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    }
}

fn use_dict(answer: &Answer, rules: &Rules) -> Value {
    let found = &answer.found;
    let changes = answer.changes.iter().map(|change| {
        json!({
            "who": change.who,
            "when": when(change.when),
            "source": change.source.url,
            "read": change.source.read.to_string(),
        })
    });
    let certificate = found.certificate.as_ref().map(|certificate| {
        json!({
            "name": certificate.name,
            "owner": certificate.owner,
            "issuer": certificate.issuer,
            "issuer_owner": certificate.issuer_owner,
            "begins": certificate.begins.map(|day| day.to_string()),
            "ends": certificate.ends.map(|day| day.to_string()),
            "public": certificate.public,
            "root": certificate.is_root,
            "wrong_name": certificate.has_wrong_name,
        })
    });
    json!({
        "algorithm": found.algorithm,
        "written": found.written,
        "post_quantum": post_quantum(&found.algorithm, rules),
        "role": found.role.word(),
        "standing": found.standing.word(),
        "address": found.place.address,
        "line": (found.place.line > 0).then_some(found.place.line),
        "state": answer.state.key(),
        "why": answer.why,
        "flaw": answer.flaw,
        "changes": changes.collect::<Vec<Value>>(),
        "source": answer.source.as_ref().map(|source| &source.url),
        "read": answer.source.as_ref().map(|source| source.read.to_string()),
        "certificate": certificate,
    })
}

// --- the text ------------------------------------------------------------------------------------

/// Readable in every language, without the characters that could change a terminal.
pub fn to_json(content: &Value) -> String {
    let mut out = String::new();
    value(content, 0, &mut out);
    out.push('\n');
    out
}

fn value(content: &Value, depth: usize, out: &mut String) {
    let line = |depth: usize, out: &mut String| {
        out.push('\n');
        out.push_str(&"  ".repeat(depth));
    };
    match content {
        Value::String(text) => string(text, out),
        Value::Array(items) if !items.is_empty() => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                line(depth + 1, out);
                value(item, depth + 1, out);
            }
            line(depth, out);
            out.push(']');
        }
        Value::Object(members) if !members.is_empty() => {
            out.push('{');
            for (at, (key, item)) in members.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                line(depth + 1, out);
                string(key, out);
                out.push_str(": ");
                value(item, depth + 1, out);
            }
            line(depth, out);
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Control characters, text direction, and "##[" which commands GitHub, are written as codes.
fn string(text: &str, out: &mut String) {
    out.push('"');
    let mut letters = text.chars().peekable();
    while let Some(c) = letters.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            '#' if letters.peek() == Some(&'[') => out.push_str("\\u0023"),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_quantum_comes_from_the_rules() {
        let rules = Rules::load().expect("rules");
        for (algorithm, expected) in [
            ("X25519MLKEM768", Some(true)),
            ("ML-DSA-65", Some(true)),
            ("X25519", Some(false)),
            ("RSA-2048", Some(false)),
            ("AES-128", None),
            ("SHA-256", None),
            ("TLS 1.3", None),
            // Not in the rules: a name that looks post-quantum is not enough.
            ("X25519MLKEM9999", None),
        ] {
            assert_eq!(post_quantum(algorithm, &rules), expected, "{algorithm}");
        }
    }

    #[test]
    fn json_keeps_its_form() {
        let content = json!({
            "a": [0, null, true],
            "b": {},
            "c": [],
            "d": "a\u{1b}[2J\u{9b}\u{202e}b ##[error]c → é\u{7f}\"\\",
        });
        let expected = concat!(
            "{\n  \"a\": [\n    0,\n    null,\n    true\n  ],\n",
            "  \"b\": {},\n  \"c\": [],\n",
            "  \"d\": \"a\\u001b[2J\\u009b\\u202eb #\\u0023[error]c → é\\u007f\\\"\\\\\"\n}\n"
        );
        let text = to_json(&content);
        assert_eq!(text, expected);
        assert_eq!(serde_json::from_str::<Value>(&text).ok(), Some(content));
    }
}
