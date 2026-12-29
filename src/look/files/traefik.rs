//! Traefik: `minVersion`, `cipherSuites` and `curvePreferences`.

use super::{Reading, yaml};
use crate::look::names::{self, Agreement};
use crate::model::{Role, Seen, Service};

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let Some((key, value)) = yaml::entry(line) else {
            continue;
        };
        let (at, code) = (index + 1, line.trim());
        match key {
            "minVersion" => {
                reading.versions(at, code, &yaml::values(&lines, index, value), "1.3");
            }
            "curvePreferences" => {
                reading.groups(at, code, &yaml::values(&lines, index, value));
            }
            "cipherSuites" => {
                for suite in yaml::values(&lines, index, value).split_whitespace() {
                    cipher(&mut reading, at, suite);
                }
            }
            _ => {}
        }
    }
    reading.seen("Traefik", Service::Tls)
}

/// A suite with its name of IANA.
fn cipher(reading: &mut Reading<'_>, at: usize, suite: &str) {
    let mut known = names::TLS13_SUITES
        .iter()
        .chain(&names::USUAL_SUITES)
        .chain(&names::WEAK_SUITES);
    if !known.any(|(_, name)| *name == suite) {
        return reading.doubt(at, &format!("ciphound does not know {suite}"));
    }
    for (algorithm, role) in names::suite_parts(suite) {
        reading.write(at, suite, &algorithm, role);
    }
    let exchange = match names::agreement(suite) {
        Agreement::Rsa => "RSA",
        Agreement::FiniteField => "DH",
        _ => return,
    };
    reading.write(at, suite, exchange, Role::KeyExchange);
}
