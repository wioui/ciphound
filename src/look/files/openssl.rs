//! `openssl.cnf`: what every program that uses OpenSSL gets.

use super::{Reading, ciphers, code_of};
use crate::model::{Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let Some((key, value)) = code.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key.rsplit('.').next().unwrap_or(key) {
            "Groups" | "Curves" => reading.groups(at, code, value),
            "MinProtocol" => reading.versions(at, code, value, "TLSv1.3"),
            // A highest version below TLS 1.3 turns it off.
            "MaxProtocol" => reading.versions(at, code, value, value),
            "CipherString" => ciphers::read(&mut reading, at, code, value),
            "Ciphersuites" => ciphers::read(&mut reading, at, code, value),
            _ => {}
        }
    }
    reading.seen("OpenSSL", Service::Tls)
}
