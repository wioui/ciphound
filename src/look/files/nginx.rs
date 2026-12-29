//! nginx: `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_conf_command`.

use super::{Reading, ciphers, code_of, is_template};
use crate::model::{Role, Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        // A block opens or closes around a directive, but not inside a template.
        let ends: &[char] = match is_template(code) {
            true => &[';'],
            false => &[';', '{', '}'],
        };
        for statement in code.split(ends) {
            let statement = statement.trim();
            let Some((word, value)) = statement.split_once(char::is_whitespace) else {
                continue;
            };
            let value = value.trim();
            match word {
                "ssl_protocols" => protocols(&mut reading, at, code, value),
                "ssl_ciphers" => ciphers::read(&mut reading, at, code, value),
                "ssl_ecdh_curve" => reading.groups(at, code, value),
                "ssl_conf_command" => command(&mut reading, at, code, value),
                _ => {}
            }
        }
    }
    reading.seen("nginx", Service::Tls)
}

fn protocols(reading: &mut Reading<'_>, at: usize, code: &str, value: &str) {
    if is_template(value) {
        return reading.doubt(at, "a variable stands for the versions of TLS");
    }
    for word in value.split_whitespace() {
        match super::version(word) {
            Some(found) => reading.write(at, code, super::VERSIONS[found], Role::Protocol),
            None => reading.doubt(at, "the version of TLS on this line is not known"),
        }
    }
}

fn command(reading: &mut Reading<'_>, at: usize, code: &str, value: &str) {
    let Some((key, value)) = value.split_once(char::is_whitespace) else {
        return;
    };
    let value = value.trim();
    match key {
        "Groups" | "Curves" => reading.groups(at, code, value),
        "CipherString" => ciphers::read(reading, at, code, value),
        "MinProtocol" => reading.versions(at, code, value, "TLSv1.3"),
        _ => {}
    }
}
