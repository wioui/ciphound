//! The answer as a CBOM: CycloneDX 1.7, or 1.6 when asked.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::model::{Answer, Certificate, Report, Role, When};
use crate::report::data::to_json;
use crate::rules::Rules;

/// The versions that ciphound can write.
pub const VERSIONS: [&str; 2] = ["1.7", "1.6"];

const MOST_PLACES: usize = 50;

pub fn render(report: &Report, rules: &Rules, version: &str) -> String {
    // By reference, so that the same uses give the same file.
    let mut assets: BTreeMap<String, Vec<&Answer>> = BTreeMap::new();
    for answer in report.ports.iter().flat_map(|port| &port.answers) {
        let found = &answer.found;
        let plain = reference(found.role, &found.algorithm);
        if let Some(certificate) = &found.certificate {
            let own = format!("{plain}/{}", fingerprint(certificate));
            assets.entry(own).or_default().push(answer);
        }
        assets.entry(plain).or_default().push(answer);
    }
    let components: Vec<Value> = assets
        .iter()
        .filter_map(|(bom_ref, answers)| component(bom_ref, answers, rules, version))
        .collect();
    let refs: Vec<&String> = assets.keys().collect();

    let mut document = Map::new();
    document.insert("bomFormat".to_owned(), json!("CycloneDX"));
    document.insert("specVersion".to_owned(), json!(version));
    if let Some(serial) = serial() {
        document.insert("serialNumber".to_owned(), json!(serial));
    }
    let rest = json!({
        "version": 1,
        "metadata": {
            "timestamp": format!("{}T00:00:00Z", report.day),
            "tools": {"components": [
                {"type": "application", "name": "ciphound", "version": crate::VERSION},
            ]},
            "component": {"type": "application", "name": report.title, "bom-ref": "target"},
        },
        "components": components,
        "dependencies": [{"ref": "target", "dependsOn": refs}],
    });
    if let Value::Object(rest) = rest {
        document.extend(rest);
    }
    to_json(&Value::Object(document))
}

fn reference(role: Role, algorithm: &str) -> String {
    format!("crypto/{}/{algorithm}", role.word())
        .to_lowercase()
        .replace(' ', "-")
}

/// Two certificates never share a reference: FNV-1a of what tells them apart.
fn fingerprint(certificate: &Certificate) -> String {
    let all = format!(
        "{}\n{}\n{:?}\n{:?}",
        certificate.name, certificate.owner, certificate.begins, certificate.ends
    );
    let hash = all.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

/// A random UUID, of version 4.
fn serial() -> Option<String> {
    let mut bytes = [0_u8; 16];
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.secure_random.fill(&mut bytes).ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut uuid = String::from("urn:uuid:");
    for (at, byte) in bytes.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            uuid.push('-');
        }
        uuid.push_str(&format!("{byte:02x}"));
    }
    Some(uuid)
}

fn component(bom_ref: &str, answers: &[&Answer], rules: &Rules, version: &str) -> Option<Value> {
    let worst = *answers.iter().min_by_key(|answer| answer.state)?;
    let found = &worst.found;
    let plain = reference(found.role, &found.algorithm);
    let certificate = found.certificate.as_ref().filter(|_| bom_ref != plain);

    let places: BTreeSet<(String, usize)> = answers
        .iter()
        .map(|answer| {
            let place = &answer.found.place;
            match place.port {
                0 => (place.host.clone(), place.line),
                _ => (place.to_string(), 0),
            }
        })
        .collect();
    let places = places.into_iter().take(MOST_PLACES);
    let occurrences: Vec<Value> = places
        .map(|(location, line)| match line {
            0 => json!({"location": location}),
            line => json!({"location": location, "line": line}),
        })
        .collect();

    let mut properties = Vec::new();
    let mut property = |name: &str, value: &str| {
        properties.push(json!({"name": format!("ciphound:{name}"), "value": value}));
    };
    // The names that `look::bom` reads again: the same certificate has the same answer.
    if let Some(certificate) = certificate {
        property("role", found.role.word());
        property("public", &certificate.public.to_string());
        property("root", &certificate.is_root.to_string());
    }
    property("state", worst.state.key());
    property("standing", found.standing.word());
    if !worst.why.is_empty() {
        property("why", &worst.why);
    }
    let changes = answers.iter().flat_map(|answer| &answer.changes);
    let days: BTreeSet<String> = changes
        .filter_map(|change| match change.when {
            When::Day(day) => Some(day.to_string()),
            When::NextRelease => None,
        })
        .collect();
    for day in &days {
        property("stops", day);
    }
    let sources: BTreeSet<&str> = answers
        .iter()
        .flat_map(|answer| {
            let changes = answer.changes.iter().map(|change| &change.source);
            changes.chain(&answer.source)
        })
        .map(|source| source.url.as_str())
        .collect();
    for source in sources {
        property("source", source);
    }

    let (kind, name, crypto) = match certificate {
        _ if found.role == Role::Library => ("library", found.algorithm.clone(), None),
        Some(certificate) => {
            let mut details = Map::new();
            let mut put = |key: &str, value: String| {
                details.insert(key.to_owned(), json!(value));
            };
            put(
                "subjectName",
                full_name(&certificate.name, &certificate.owner),
            );
            if !certificate.issuer.is_empty() {
                let issuer = full_name(&certificate.issuer, &certificate.issuer_owner);
                put("issuerName", issuer);
            }
            if let Some(day) = certificate.begins {
                put("notValidBefore", format!("{day}T00:00:00Z"));
            }
            if let Some(day) = certificate.ends {
                put("notValidAfter", format!("{day}T00:00:00Z"));
            }
            // Both forms: some viewers only read the old one.
            put("signatureAlgorithmRef", plain.clone());
            if version == "1.7" {
                let related = json!([{"type": "algorithm", "ref": plain}]);
                details.insert("relatedCryptographicAssets".to_owned(), related);
            }
            let print = fingerprint(certificate);
            let short = print.get(..8).unwrap_or(&print);
            let name = format!("{} ({}, {short})", certificate.name, found.algorithm);
            let crypto = json!({"assetType": "certificate", "certificateProperties": details});
            ("cryptographic-asset", name, Some(crypto))
        }
        None => {
            let crypto = if found.role == Role::Protocol {
                protocol(&found.algorithm)
            } else {
                algorithm(found.role, &found.algorithm, rules, version)
            };
            ("cryptographic-asset", found.algorithm.clone(), Some(crypto))
        }
    };

    let mut component = Map::new();
    component.insert("type".to_owned(), json!(kind));
    component.insert("bom-ref".to_owned(), json!(bom_ref));
    component.insert("name".to_owned(), json!(name));
    if let Some(crypto) = crypto {
        component.insert("cryptoProperties".to_owned(), crypto);
    }
    let evidence = json!({"occurrences": occurrences});
    component.insert("evidence".to_owned(), evidence);
    component.insert("properties".to_owned(), json!(properties));
    Some(Value::Object(component))
}

/// "CN=WE1, O=Google Trust Services". A comma would start another part.
fn full_name(name: &str, owner: &str) -> String {
    let plain = |text: &str| text.replace([',', '/', '='], " ");
    match owner {
        "" => format!("CN={}", plain(name)),
        owner => format!("CN={}, O={}", plain(name), plain(owner)),
    }
}

fn protocol(name: &str) -> Value {
    let (kind, version) = match name.split_once(' ') {
        Some(("TLS", version)) => ("tls", Some(version)),
        Some(("SSH", version)) => ("ssh", Some(version)),
        Some(("SSL", _)) => ("other", None),
        _ => ("ssh", None),
    };
    let mut properties = Map::new();
    properties.insert("type".to_owned(), json!(kind));
    if let Some(version) = version {
        properties.insert("version".to_owned(), json!(version));
    }
    json!({"assetType": "protocol", "protocolProperties": properties})
}

fn algorithm(role: Role, name: &str, rules: &Rules, version: &str) -> Value {
    let primitive = match role {
        Role::KeyExchange if name.contains("MLKEM") || name.contains("ML-KEM") => "kem",
        Role::KeyExchange if name.starts_with("sntrup") => "kem",
        Role::KeyExchange if name.starts_with("RSA") => "pke",
        Role::KeyExchange => "key-agree",
        Role::Signature | Role::Authority => "signature",
        Role::Hash => "hash",
        Role::Encryption if name.ends_with("GCM") || name.ends_with("Poly1305") => "ae",
        Role::Encryption if name == "RC4" => "stream-cipher",
        Role::Encryption if name == "NULL" || name == "export" => "other",
        Role::Encryption => "block-cipher",
        Role::Protocol | Role::Library => "other",
    };
    let mut properties = Map::new();
    properties.insert("primitive".to_owned(), json!(primitive));

    let known = rules.algorithm(name);
    let size = match known {
        Some((_, Some(size))) => Some(size.to_string()),
        _ => ["AES-", "SHA-", "ML-KEM-", "ML-DSA-", "Camellia-"]
            .iter()
            .find_map(|family| name.strip_prefix(family))
            .and_then(|rest| rest.split('-').next())
            .filter(|size| *size != "1")
            .map(str::to_owned),
    };
    if let Some(size) = size {
        properties.insert("parameterSetIdentifier".to_owned(), json!(size));
    }

    // The name of 1.6, and the one of the list of 1.7.
    let curve = match name {
        "P-256" => Some(("secp256r1", "nist/P-256")),
        "P-384" => Some(("secp384r1", "nist/P-384")),
        "P-521" => Some(("secp521r1", "nist/P-521")),
        "secp256k1" => Some(("secp256k1", "secg/secp256k1")),
        "brainpoolP256r1" => Some((name, "brainpool/brainpoolP256r1")),
        "brainpoolP384r1" => Some((name, "brainpool/brainpoolP384r1")),
        "brainpoolP512r1" => Some((name, "brainpool/brainpoolP512r1")),
        "X25519" => Some(("Curve25519", "other/Curve25519")),
        "X448" => Some(("Curve448", "other/Curve448")),
        "Ed25519" => Some(("Ed25519", "other/Ed25519")),
        "Ed448" => Some(("Ed448", "other/Ed448")),
        _ => None,
    };
    if let Some((old, new)) = curve {
        let (key, value) = match version {
            "1.6" => ("curve", old),
            _ => ("ellipticCurve", new),
        };
        properties.insert(key.to_owned(), json!(value));
    }

    // 0 does not mean "not checked": a level that is not known is left out.
    if let Some((known, _)) = known {
        let level = if known.falls_to_quantum {
            Some(0)
        } else {
            match name {
                "ML-KEM-512" => Some(1),
                "ML-DSA-44" => Some(2),
                "X25519MLKEM768" | "SecP256r1MLKEM768" | "curveSM2MLKEM768" => Some(3),
                "ML-KEM-768" | "ML-DSA-65" => Some(3),
                "SecP384r1MLKEM1024" | "ML-KEM-1024" | "ML-DSA-87" => Some(5),
                _ => None,
            }
        };
        if let Some(level) = level {
            properties.insert("nistQuantumSecurityLevel".to_owned(), json!(level));
        }
    }
    json!({"assetType": "algorithm", "algorithmProperties": properties})
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::{Judged, Origin, Place, Seen, Service, Standing, State, Use};

    /// A server with a post-quantum key exchange and an RSA certificate.
    pub fn report() -> Report {
        let day = jiff::civil::date(2026, 12, 29);
        let place = Place {
            host: "example.com".to_owned(),
            port: 443,
            ..Place::default()
        };
        let certificate = Certificate {
            name: "example.com".to_owned(),
            issuer: "Test CA".to_owned(),
            begins: Some(day),
            ends: Some(jiff::civil::date(2027, 3, 1)),
            ..Certificate::default()
        };
        let answer = |algorithm: &str, role, certificate| Answer {
            found: Use {
                algorithm: algorithm.to_owned(),
                written: algorithm.to_owned(),
                role,
                place: place.clone(),
                standing: Standing::Chosen,
                certificate,
            },
            state: State::Plan,
            why: String::new(),
            flaw: None,
            changes: Vec::new(),
            source: None,
        };
        let seen = Seen {
            origin: Origin::Server,
            program: None,
            holder: None,
            service: Service::Tls,
            place: place.clone(),
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            uses: Vec::new(),
            not_read: Vec::new(),
        };
        let answers = vec![
            answer("X25519MLKEM768", Role::KeyExchange, None),
            answer("TLS 1.3", Role::Protocol, None),
            answer("RSA-2048", Role::Signature, Some(certificate)),
        ];
        Report {
            target: "example.com".to_owned(),
            title: "example.com".to_owned(),
            day,
            rules: day,
            ports: vec![Judged { seen, answers }],
            ..Report::default()
        }
    }

    #[test]
    fn the_same_uses_give_the_same_file() {
        let rules = Rules::load().expect("rules");
        let without_serial = || {
            let text = render(&report(), &rules, "1.7");
            let lines = text.lines().filter(|line| !line.contains("serialNumber"));
            lines.collect::<Vec<_>>().join("\n")
        };
        assert_eq!(without_serial(), without_serial());
    }
}
