//! Apache: `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd`.

use super::{Reading, VERSIONS, ciphers, code_of, is_template};
use crate::model::{Role, Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let Some((word, value)) = code.split_once(char::is_whitespace) else {
            continue;
        };
        let value = value.trim();
        match word.to_ascii_lowercase().as_str() {
            "sslprotocol" => protocols(&mut reading, at, code, value),
            // "SSLCipherSuite TLSv1.3 ..." is the list of TLS 1.3.
            "sslciphersuite" if !value.starts_with("TLSv1.3") => {
                ciphers::read(&mut reading, at, code, value);
            }
            "sslopensslconfcmd" => {
                if let Some((key, value)) = value.split_once(char::is_whitespace)
                    && matches!(key, "Groups" | "Curves")
                {
                    reading.groups(at, code, value.trim());
                }
            }
            _ => {}
        }
    }
    reading.seen("Apache", Service::Tls)
}

/// "all -TLSv1 +TLSv1.2": each word adds or takes away.
fn protocols(reading: &mut Reading<'_>, at: usize, code: &str, value: &str) {
    if is_template(value) {
        return reading.doubt(at, "a variable stands for the versions of TLS");
    }
    let mut on = [false; VERSIONS.len()];
    for word in value.split_whitespace() {
        let (is_added, word) = match word.strip_prefix('-') {
            Some(rest) => (false, rest),
            None => (true, word.strip_prefix('+').unwrap_or(word)),
        };
        if word.eq_ignore_ascii_case("all") {
            on = [false, true, true, true, true].map(|it| it && is_added);
            continue;
        }
        match super::version(word) {
            Some(found) => on[found] = is_added,
            None => reading.doubt(at, "the version of TLS on this line is not known"),
        }
    }
    for (version, is_on) in VERSIONS.iter().zip(on) {
        if is_on {
            reading.write(at, code, version, Role::Protocol);
        }
    }
}
