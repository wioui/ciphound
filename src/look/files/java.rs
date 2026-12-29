//! `java.security`: what Java refuses, and the groups it offers.

use super::{Reading, code_of};
use crate::model::{Role, Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let mut whole = code_of(line).to_owned();
        // A "\" at the end goes on with the next line.
        while whole.ends_with('\\') && whole.len() < 20_000 {
            whole.pop();
            match lines.next() {
                Some((_, next)) => whole.push_str(next.trim()),
                None => break,
            }
        }
        let Some((key, value)) = whole.split_once('=') else {
            continue;
        };
        let (key, at) = (key.trim(), index + 1);
        match key {
            "jdk.tls.disabledAlgorithms" => {
                for (off, version) in [("TLSv1", "TLS 1.0"), ("TLSv1.1", "TLS 1.1")] {
                    if !value.split(',').any(|word| word.trim() == off) {
                        reading.write(at, code_of(line), version, Role::Protocol);
                    }
                }
            }
            "jdk.tls.namedGroups" => reading.groups(at, code_of(line), value),
            _ => {}
        }
    }
    reading.seen("Java", Service::Tls)
}
