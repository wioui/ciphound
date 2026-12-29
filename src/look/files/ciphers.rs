//! The list of ciphers of OpenSSL: "HIGH:!aNULL:!MD5".

use super::{Reading, is_template};
use crate::model::Role;

const RSA: &str = "TLS_RSA_WITH_AES_128_GCM_SHA256";
const DHE: &str = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256";

/// Groups of suites that hold the key exchange with the RSA key of the certificate.
const WITH_RSA: [&str; 9] = [
    "HIGH", "ALL", "DEFAULT", "MEDIUM", "AES", "AESGCM", "AES128", "AES256", "CAMELLIA",
];
/// Words that add nothing against a list.
const PLAIN: [&str; 14] = [
    "ECDHE", "EECDH", "KECDHE", "KEECDH", "ARSA", "AECDSA", "ECDSA", "CHACHA20", "SHA", "SHA1",
    "SHA256", "SHA384", "MD5", "TLSV1.2",
];

fn weak(word: &str) -> Option<(&'static str, Role)> {
    let encryption = |name| Some((name, Role::Encryption));
    if ["ANULL", "ADH", "AECDH"].contains(&word)
        || word.starts_with("ADH-")
        || word.starts_with("AECDH-")
    {
        Some(("anonymous", Role::Signature))
    } else if word.contains("RC4") {
        encryption("RC4")
    } else if word.contains("3DES") || word.contains("DES-CBC3") {
        encryption("3DES")
    } else if word == "DES" || word.contains("DES-CBC-") {
        encryption("DES")
    } else if word == "ENULL" || word.contains("NULL") {
        encryption("NULL")
    } else if word.starts_with("EXP") {
        encryption("export")
    } else if word.contains("IDEA") {
        encryption("IDEA")
    } else if word.contains("SEED") {
        encryption("SEED")
    } else if word.contains("RC2") {
        encryption("RC2")
    } else {
        None
    }
}

fn encryption(word: &str) -> Option<&'static str> {
    let word = word.replace('_', "-").replace("AES-", "AES");
    if word.contains("CHACHA20") {
        Some("ChaCha20-Poly1305")
    } else if word.contains("AES128-GCM") {
        Some("AES-128-GCM")
    } else if word.contains("AES256-GCM") {
        Some("AES-256-GCM")
    } else if word.contains("CCM") {
        None
    } else if word.contains("AES128-") {
        Some("AES-128-CBC")
    } else if word.contains("AES256-") {
        Some("AES-256-CBC")
    } else {
        None
    }
}

pub(super) fn read(reading: &mut Reading<'_>, line: usize, written: &str, value: &str) {
    if is_template(value) {
        return reading.doubt(line, "a variable stands for the list of ciphers");
    }
    let value = value
        .replace(['"', '\'', '[', ']', ';'], " ")
        .replace('|', ":");
    let words = || {
        value
            .split([':', ',', ' '])
            .filter(|word| !word.is_empty() && !word.starts_with('@'))
            .map(str::to_ascii_uppercase)
    };
    let removed: Vec<String> = words()
        .filter_map(|word| word.strip_prefix(['!', '-']).map(str::to_owned))
        .collect();
    let is_removed = |names: &[&str]| removed.iter().any(|word| names.contains(&word.as_str()));
    let no_rsa = is_removed(&["RSA", "KRSA"]);
    let no_dh = is_removed(&["DH", "DHE", "EDH", "KDHE", "KEDH"]);
    let no_ecdh = is_removed(&["ECDH", "ECDHE", "EECDH", "KECDHE", "KEECDH"]);
    let shown = value.trim();
    let mut unknown = Vec::new();
    for word in words() {
        if word.starts_with(['!', '-', '+']) || removed.contains(&word) {
            continue;
        }
        let parts: Vec<&str> = word.split('+').collect();
        let has = |names: &[&str]| parts.iter().any(|part| names.contains(part));
        if let Some((name, role)) = parts.iter().find_map(|part| weak(part)) {
            let is_gone = removed.iter().any(|gone| weak(gone) == Some((name, role)));
            if !is_gone {
                reading.write(line, written, name, role);
            }
            continue;
        }
        let is_suite = word.contains('-') || word.starts_with("TLS_");
        let is_ephemeral = has(&["ECDHE", "EECDH", "KECDHE", "KEECDH"])
            || word.starts_with("ECDHE-")
            || word.starts_with("TLS_");
        let is_dh = has(&["DHE", "EDH", "KDHE", "KEDH"])
            || ["DHE-", "EDH-"].iter().any(|start| word.starts_with(start));
        let is_rsa = has(&["RSA", "KRSA"])
            || has(&WITH_RSA)
            || ["AES", "CAMELLIA"]
                .iter()
                .any(|start| is_suite && word.starts_with(start));
        if let Some(name) = encryption(&word) {
            reading.write(line, written, name, Role::Encryption);
        }
        // What a list also has decides what is left without a name: "RSA" alone, or with others.
        if (is_ephemeral || has(&["HIGH", "ALL", "DEFAULT", "MEDIUM"])) && !no_ecdh {
            reading.write(line, written, "ECDH", Role::KeyExchange);
        }
        if is_ephemeral {
        } else if is_dh {
            if !no_dh {
                let as_suite = format!("{DHE} in: {shown}");
                reading.write(line, &as_suite, "DH", Role::KeyExchange);
            }
        } else if is_rsa {
            if !no_rsa {
                let as_suite = format!("{RSA} in: {shown}");
                reading.write(line, &as_suite, "RSA", Role::KeyExchange);
            }
        } else if !parts.iter().all(|part| PLAIN.contains(part)) {
            unknown.push(word);
        }
    }
    if !unknown.is_empty() {
        let reason = format!("unknown in the list of ciphers: {}", unknown.join(", "));
        reading.doubt(line, &reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(list: &str) -> String {
        let mut reading = Reading::new("a.conf");
        read(&mut reading, 1, list, list);
        let uses = reading.uses.iter().map(|found| found.algorithm.clone());
        uses.collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn what_is_removed_is_not_used() {
        assert_eq!(found("HIGH:!aNULL:!MD5"), "ECDH RSA");
        assert_eq!(found("HIGH:!aNULL:!kRSA:!3DES"), "ECDH");
        assert_eq!(
            found("ECDHE+AESGCM:ECDHE+CHACHA20:!RC4"),
            "ECDH ChaCha20-Poly1305"
        );
        assert_eq!(found("RC4:DES-CBC3-SHA"), "RC4 3DES");
        assert_eq!(found("ECDHE-RSA-AES128-GCM-SHA256"), "AES-128-GCM ECDH");
        assert_eq!(found("DHE-RSA-AES256-GCM-SHA384"), "AES-256-GCM DH");
        assert_eq!(found("AES128-SHA"), "AES-128-CBC RSA");
    }
}
