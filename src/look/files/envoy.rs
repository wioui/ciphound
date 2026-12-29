//! Envoy: `tls_minimum_protocol_version`, `cipher_suites` and `ecdh_curves`.

use super::{Reading, ciphers, yaml};
use crate::model::{Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let Some((key, value)) = yaml::entry(line) else {
            continue;
        };
        let (at, code) = (index + 1, line.trim());
        let values = || yaml::values(&lines, index, value);
        match key {
            "tls_minimum_protocol_version" => reading.versions(at, code, &values(), "1.3"),
            "cipher_suites" => ciphers::read(&mut reading, at, code, &values()),
            "ecdh_curves" => reading.groups(at, code, &values()),
            _ => {}
        }
    }
    reading.seen("Envoy", Service::Tls)
}
