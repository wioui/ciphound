//! HAProxy: the defaults of the `bind` lines, and each `bind` line.

use super::{Reading, VERSIONS, ciphers, code_of};
use crate::model::{Role, Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let words: Vec<&str> = code.split_whitespace().collect();
        let next = |key: &str| {
            let found = words.iter().position(|word| *word == key)?;
            words.get(found + 1).copied()
        };
        match words.first().copied() {
            Some("ssl-default-bind-ciphers") => {
                ciphers::read(&mut reading, at, code, &words[1..].join(" "));
            }
            Some("ssl-default-bind-curves") => reading.groups(at, code, &words[1..].join(" ")),
            Some("ssl-default-bind-options") => versions(&mut reading, at, code, &words),
            Some("bind") => {
                versions(&mut reading, at, code, &words);
                if let Some(value) = next("curves") {
                    reading.groups(at, code, value);
                }
                if let Some(value) = next("ciphers") {
                    ciphers::read(&mut reading, at, code, value);
                }
            }
            _ => {}
        }
    }
    reading.seen("HAProxy", Service::Tls)
}

fn versions(reading: &mut Reading<'_>, at: usize, code: &str, words: &[&str]) {
    let after = |key: &str| {
        let found = words.iter().position(|word| *word == key)?;
        words.get(found + 1).copied()
    };
    let off = ["", "no-tlsv10", "no-tlsv11", "no-tlsv12", "no-tlsv13"];
    let (min, max) = (after("ssl-min-ver"), after("ssl-max-ver"));
    let has_off = words.iter().any(|word| off[1..].contains(word));
    if min.is_none() && max.is_none() && !has_off {
        return;
    }
    // Without a lowest version, HAProxy of today starts at TLS 1.2.
    let low = min
        .map(super::version)
        .unwrap_or(Some(if has_off { 1 } else { 3 }));
    let high = max.map(super::version).unwrap_or(Some(4));
    let (Some(low), Some(high)) = (low, high) else {
        return reading.doubt(at, "the version of TLS on this line is not known");
    };
    for found in low.max(1)..=high {
        if !words.contains(&off[found]) {
            reading.write(at, code, VERSIONS[found], Role::Protocol);
        }
    }
}
