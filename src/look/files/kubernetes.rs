//! Kubernetes: the TLS of an Ingress, and the keys of cert-manager.

use super::{Reading, ciphers, yaml};
use crate::model::{Role, Seen, Service};

pub(super) fn is_it(text: &str) -> bool {
    text.lines().any(|line| {
        matches!(
            yaml::entry(line),
            Some(("kind", "Ingress" | "ConfigMap" | "Certificate"))
        )
    })
}

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let lines: Vec<&str> = text.lines().collect();
    let mut is_certificate = false;
    let mut key_of: Option<(usize, String, String)> = None;
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with("---") {
            finish(&mut reading, key_of.take());
            is_certificate = false;
        }
        let Some((key, value)) = yaml::entry(line) else {
            continue;
        };
        let (at, code) = (index + 1, line.trim());
        let value = value.trim_matches(['"', '\'']);
        match key.trim_start_matches("nginx.ingress.kubernetes.io/") {
            "kind" => is_certificate = value == "Certificate",
            "ssl-protocols" => {
                for word in value.split_whitespace() {
                    reading.versions(at, code, word, word);
                }
            }
            "ssl-ciphers" => ciphers::read(&mut reading, at, code, value),
            "privateKey" if is_certificate => key_of = Some((at, String::new(), String::new())),
            "algorithm" if is_certificate => {
                if let Some(found) = &mut key_of {
                    (found.0, found.1) = (at, value.to_owned());
                }
            }
            "size" if is_certificate => {
                if let Some(found) = &mut key_of {
                    found.2 = value.to_owned();
                }
            }
            _ => {}
        }
    }
    finish(&mut reading, key_of);
    reading.seen("Kubernetes", Service::Tls)
}

fn finish(reading: &mut Reading<'_>, key: Option<(usize, String, String)>) {
    let Some((at, algorithm, size)) = key else {
        return;
    };
    let name = match (algorithm.as_str(), size.as_str()) {
        ("RSA", "") => "RSA-2048".to_owned(),
        ("RSA", size) if size.parse::<u32>().is_ok() => format!("RSA-{size}"),
        ("ECDSA", "" | "256") => "P-256".to_owned(),
        ("ECDSA", "384") => "P-384".to_owned(),
        ("ECDSA", "521") => "P-521".to_owned(),
        ("Ed25519", _) => "Ed25519".to_owned(),
        ("", _) => return,
        _ => return reading.doubt(at, "the key of this certificate is not clear"),
    };
    let written = format!("privateKey {algorithm} {size}");
    reading.write(at, &written, &name, Role::Signature);
}
