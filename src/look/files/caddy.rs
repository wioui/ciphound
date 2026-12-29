//! Caddy: the lines of a `tls` block.

use super::{Reading, ciphers, code_of};
use crate::model::{Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let mut depth = 0_usize;
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let words: Vec<&str> = code.split_whitespace().collect();
        if depth > 0 {
            match words[..] {
                ["protocols", low] => reading.versions(at, code, low, "tls1.3"),
                ["protocols", low, high] => reading.versions(at, code, low, high),
                ["curves", ..] => reading.groups(at, code, &words[1..].join(" ")),
                ["ciphers", ..] => ciphers::read(&mut reading, at, code, &words[1..].join(" ")),
                _ => {}
            }
        }
        if code.ends_with('{') && (depth > 0 || words.first() == Some(&"tls")) {
            depth += 1;
        } else if code == "}" {
            depth = depth.saturating_sub(1);
        }
    }
    reading.seen("Caddy", Service::Tls)
}
