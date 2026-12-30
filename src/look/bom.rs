//! The CBOM of another tool: CycloneDX 1.6 and 1.7.

mod spell;

use std::collections::BTreeMap;

use jiff::civil::Date;
use serde_json::Value;

use self::spell::Hints;
use crate::clean;
use crate::errors::{CiphoundError, Result};
use crate::look::names;
use crate::model::{
    Certificate, Found, NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Use,
};
use crate::rules::Rules;

const MOST_BYTES: usize = 64 << 20;
const MOST_COMPONENTS: usize = 50_000;

/// True for a text that looks like a CycloneDX document.
pub fn is_bom(text: &str) -> bool {
    // The keys of JSON have no order: the name of the format can come last.
    text.trim_start().starts_with('{')
        && text.contains("\"bomFormat\"")
        && text.contains("CycloneDX")
}

/// True for the CBOM that ciphound wrote about the folder that it is in: `ciphound . --cbom`.
pub fn is_of_folder(text: &str) -> bool {
    let Ok(document) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    let about = &document["metadata"];
    let tool = &about["tools"]["components"][0]["name"];
    let name = about["component"]["name"].as_str().unwrap_or_default();
    tool == "ciphound" && [".", "./"].contains(&name)
}

/// Each entry becomes a use, or a doubt. `name` is the path of the file, as it is shown.
pub fn read(name: &str, text: &str) -> Result<Found> {
    let not_read = |why: &str| {
        CiphoundError::new(
            "not_read",
            format!("{name} cannot be read: {why}"),
            "Give a CBOM in JSON: CycloneDX 1.6 or 1.7.",
        )
    };
    if text.len() > MOST_BYTES {
        return Err(not_read("it is larger than 64 MB"));
    }
    let document: Value = serde_json::from_str(text).map_err(|_| not_read("it is not JSON"))?;
    let rules = Rules::load()?;

    let mut entries = Vec::new();
    let is_cut = !collect(&document["components"], &mut entries, &mut 0);
    let refs: BTreeMap<&str, &Value> = entries
        .iter()
        .filter_map(|entry| Some((entry["bom-ref"].as_str()?, *entry)))
        .collect();

    let mut uses = Vec::new();
    let mut doubts = Vec::new();
    let mut named = 0;
    let doubt = |reason: String, next: &str| NotRead {
        place: Place::file(name, 0),
        what: Subject::Entry,
        reason,
        next: next.to_owned(),
    };
    for entry in &entries {
        let found = read_entry(&rules, name, entry, &refs);
        if found.is_empty() {
            let called = clean::text(entry["name"].as_str().unwrap_or(""), 60);
            let reason = format!("ciphound does not know \"{called}\"");
            doubts.push(doubt(reason, "Look at this entry of the CBOM."));
        } else {
            named += 1;
            if has_unknown_authority(&found, entry) {
                let called = clean::text(entry["name"].as_str().unwrap_or(""), 60);
                let reason =
                    format!("the CBOM does not say if a public authority signed \"{called}\"");
                doubts.push(doubt(
                    reason,
                    "Ask the site, or give the file of its chain.",
                ));
            }
            uses.extend(found);
        }
    }

    let tool = tool(&document["metadata"]["tools"]);
    let count = |count: usize, one: &str, more: &str| {
        format!("{count} {}", if count == 1 { one } else { more })
    };
    let read = format!(
        "{} of {}: {}, {} can't tell",
        count(entries.len(), "entry", "entries"),
        tool.as_deref().unwrap_or("a CBOM"),
        count(named, "use", "uses"),
        doubts.len(),
    );
    if is_cut {
        let reason = "the CBOM has more than 50,000 components".to_owned();
        doubts.push(doubt(reason, "Cut it in parts."));
    }
    Ok(Found {
        title: name.to_owned(),
        seen: vec![Seen {
            origin: Origin::Bom,
            program: tool,
            holder: None,
            service: Service::Other,
            place: Place::file(name, 0),
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            uses,
            not_read: doubts,
        }],
        notes: vec![("Read".to_owned(), read)],
        ..Found::default()
    })
}

/// The cryptographic entries, also the nested ones. False when there are too many.
fn collect<'a>(list: &'a Value, found: &mut Vec<&'a Value>, seen: &mut usize) -> bool {
    for component in list.as_array().into_iter().flatten() {
        *seen += 1;
        if *seen > MOST_COMPONENTS {
            return false;
        }
        if component["type"] == "cryptographic-asset" {
            found.push(component);
        }
        if !collect(&component["components"], found, seen) {
            return false;
        }
    }
    true
}

/// The old form is a list. The new one holds components, or services as CBOMkit writes them.
fn tool(tools: &Value) -> Option<String> {
    [tools, &tools["components"], &tools["services"]]
        .into_iter()
        .find_map(|list| list.as_array()?.first()?["name"].as_str())
        .map(|name| clean::text(name, 40))
        .filter(|name| !name.is_empty())
}

fn read_entry(rules: &Rules, file: &str, entry: &Value, refs: &BTreeMap<&str, &Value>) -> Vec<Use> {
    let properties = &entry["cryptoProperties"];
    let written = clean::text(entry["name"].as_str().unwrap_or(""), 120);
    let first = &entry["evidence"]["occurrences"][0];
    let location = first["location"].as_str();
    let location = location.map(|it| clean::text(it, 300));
    let place = match location.filter(|it| !it.is_empty()) {
        Some(location) => {
            let line = first["line"].as_u64().and_then(|line| line.try_into().ok());
            Place::file(&location, line.unwrap_or(0))
        }
        None => Place::file(file, 0),
    };
    let make = |algorithm: String, written: &str, role: Role| Use {
        algorithm,
        written: written.to_owned(),
        role,
        place: place.clone(),
        standing: Standing::Said,
        certificate: None,
    };
    let all = |found: Vec<(String, Role)>| {
        let found = found.into_iter();
        found.map(|(algorithm, role)| make(algorithm, &written, role))
    };
    match properties["assetType"].as_str() {
        Some("algorithm") => all(algorithm(rules, entry, None)).collect(),
        Some("protocol") => {
            let protocol = &properties["protocolProperties"];
            let mut found: Vec<Use> = version(rules, &written, protocol)
                .map(|known| make(known, &written, Role::Protocol))
                .into_iter()
                .collect();
            let suites = protocol["cipherSuites"].as_array();
            for suite in suites.into_iter().flatten().take(500) {
                let Some(suite) = suite["name"].as_str().and_then(known_suite) else {
                    continue;
                };
                let mut parts = names::suite_parts(suite);
                if names::agreement(suite) == names::Agreement::Rsa {
                    parts.push(("RSA".to_owned(), Role::KeyExchange));
                }
                found.extend(
                    parts
                        .into_iter()
                        .map(|(name, role)| make(name, suite, role)),
                );
            }
            found
        }
        Some("certificate") => {
            let details = &properties["certificateProperties"];
            // Its signature. Without it, its key.
            let related = referred(details, "signatureAlgorithmRef", "algorithm", refs)
                .or_else(|| referred(details, "subjectPublicKeyRef", "publicKey", refs));
            let found = related.map_or_else(Vec::new, |related| {
                let properties = &related["cryptoProperties"];
                let material = &properties["relatedCryptoMaterialProperties"];
                let target = referred(material, "algorithmRef", "algorithm", refs);
                let size = material["size"].as_u64().map(|size| size.to_string());
                algorithm(rules, target.unwrap_or(related), size.as_deref())
            });
            let text = |key: &str| clean::text(details[key].as_str().unwrap_or(""), 120);
            let day = |key: &str| details[key].as_str()?.get(..10)?.parse::<Date>().ok();
            let (subject, issuer) = (text("subjectName"), text("issuerName"));
            let certificate = Certificate {
                name: Some(part_of(&subject, "CN"))
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| written.clone()),
                owner: part_of(&subject, "O"),
                issuer: part_of(&issuer, "CN"),
                issuer_owner: part_of(&issuer, "O"),
                begins: day("notValidBefore"),
                ends: day("notValidAfter"),
                public: said(entry, PUBLIC).as_deref() == Some("true"),
                is_root: said(entry, ROOT).as_deref() == Some("true"),
                has_wrong_name: false,
            };
            let role = match said(entry, ROLE).as_deref() {
                Some("authority") => Role::Authority,
                _ => Role::Signature,
            };
            found
                .into_iter()
                .map(|(algorithm, _)| Use {
                    certificate: Some(certificate.clone()),
                    ..make(algorithm, &written, role)
                })
                .collect()
        }
        // The value of a key can be a secret: it is never read.
        Some("related-crypto-material") => {
            let material = &properties["relatedCryptoMaterialProperties"];
            let size = material["size"].as_u64().map(|size| size.to_string());
            let target = referred(material, "algorithmRef", "algorithm", refs);
            let mut found =
                target.map_or_else(Vec::new, |target| algorithm(rules, target, size.as_deref()));
            if found.is_empty() {
                let hints = Hints {
                    size: size.as_deref(),
                    ..Hints::default()
                };
                found = spell::uses(rules, &written, &hints);
            }
            // A key of RSA signs, unless something shows more.
            for (name, role) in &mut found {
                if name.starts_with("RSA") {
                    *role = Role::Signature;
                }
            }
            all(found).collect()
        }
        _ => Vec::new(),
    }
}

/// What only a CBOM of ciphound says of a certificate. The standard has no field for it.
pub const ROLE: &str = "ciphound:role";
pub const PUBLIC: &str = "ciphound:public";
pub const ROOT: &str = "ciphound:root";

fn said(entry: &Value, name: &str) -> Option<String> {
    let mut properties = entry["properties"].as_array()?.iter();
    let property = properties.find(|property| property["name"] == name)?;
    property["value"].as_str().map(str::to_owned)
}

/// "WE1" for CN in "CN=WE1, O=Google Trust Services, C=US". A name without parts is the whole name.
fn part_of(name: &str, part: &str) -> String {
    let start = format!("{part}=");
    let mut parts = name.split([',', '/']).map(str::trim);
    let found = parts.find_map(|it| it.strip_prefix(&start));
    match found {
        Some(found) => found.trim_matches('"').to_owned(),
        None if part == "CN" && !name.contains('=') => name.to_owned(),
        None => String::new(),
    }
}

/// A certificate that somebody signed with an elliptic curve, and nothing says whose: browsers refuse
/// the public authorities with a P-256 key from a day.
fn has_unknown_authority(uses: &[Use], entry: &Value) -> bool {
    entry["cryptoProperties"]["assetType"] == "certificate"
        && said(entry, PUBLIC).is_none()
        && uses.iter().any(|found| {
            ["EC", "P-256"]
                .iter()
                .any(|name| found.algorithm.starts_with(name))
                || found.written.to_ascii_uppercase().contains("ECDSA")
        })
}

/// The component that a reference leads to: the old field, or the list of 1.7.
fn referred<'a>(
    details: &Value,
    old: &str,
    kind: &str,
    refs: &BTreeMap<&str, &'a Value>,
) -> Option<&'a Value> {
    let listed = details["relatedCryptographicAssets"].as_array();
    let listed = listed
        .into_iter()
        .flatten()
        .find(|asset| asset["type"] == kind)
        .and_then(|asset| asset["ref"].as_str());
    let target = details[old].as_str().or(listed)?;
    refs.get(target).copied()
}

/// The algorithms of an entry. `key_size` is the one of a key that uses it.
fn algorithm(rules: &Rules, entry: &Value, key_size: Option<&str>) -> Vec<(String, Role)> {
    let properties = &entry["cryptoProperties"]["algorithmProperties"];
    let text = |key: &str| properties[key].as_str();
    let hints = Hints {
        size: key_size.or_else(|| text("parameterSetIdentifier")),
        curve: text("ellipticCurve").or_else(|| text("curve")),
        mode: text("mode"),
        primitive: text("primitive"),
    };
    let name = clean::text(entry["name"].as_str().unwrap_or(""), 120);
    let mut found = spell::uses(rules, &name, &hints);
    if found.is_empty()
        && let Some(family) = text("algorithmFamily")
    {
        found = spell::uses(rules, &clean::text(family, 40), &hints);
    }
    found
}

/// "TLS 1.2" from the name, or from the type and the version.
fn version(rules: &Rules, name: &str, protocol: &Value) -> Option<String> {
    let is_protocol = |known: &String| {
        ["TLS ", "SSL ", "SSH ", names::STRICT]
            .iter()
            .any(|start| known.starts_with(start))
    };
    if let Some(known) = rules.meant(name).filter(is_protocol) {
        return Some(known);
    }
    let version = protocol["version"].as_str().unwrap_or("");
    let version = version.trim_start_matches(|c: char| !c.is_ascii_digit());
    match protocol["type"].as_str()? {
        "tls" => rules.meant(&format!("TLS {}", clean::text(version, 10))),
        "ssh" if version.starts_with('2') => Some("SSH 2".to_owned()),
        "ssh" if version.starts_with('1') => Some("SSH 1".to_owned()),
        _ => None,
    }
}

fn known_suite(name: &str) -> Option<&'static str> {
    let all = names::TLS13_SUITES.iter();
    let mut all = all.chain(&names::USUAL_SUITES).chain(&names::WEAK_SUITES);
    all.find(|(_, known)| *known == name)
        .map(|(_, known)| *known)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(found: &Found) -> Vec<String> {
        let uses = found.seen.iter().flat_map(|seen| &seen.uses);
        uses.map(|it| format!("{} {}", it.algorithm, it.role.word()))
            .collect()
    }

    #[test]
    fn each_entry_is_a_use_or_a_doubt() {
        let text = r#"{"bomFormat":"CycloneDX","components":[
            {"type":"cryptographic-asset","name":"SHA1withRSA","cryptoProperties":
                {"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
            {"type":"library","name":"openssl","components":[
                {"type":"cryptographic-asset","name":"TLSv1.2","cryptoProperties":
                    {"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.2"}}}]},
            {"type":"cryptographic-asset","name":"ElGamal-SHA256","cryptoProperties":
                {"assetType":"algorithm","algorithmProperties":{"primitive":"pke"}}}
        ]}"#;
        let found = read("a.json", text).expect("a CBOM");
        let expected = ["RSA signature", "SHA-1 signature", "TLS 1.2 protocol"];
        assert_eq!(words(&found), expected);
        assert_eq!(found.seen[0].not_read.len(), 1);
        assert_eq!(
            found.notes[0].1,
            "3 entries of a CBOM: 2 uses, 1 can't tell"
        );
    }

    /// The CBOM of another tool does not say if browsers know the authority: P-256 there can stop.
    #[test]
    fn the_authority_of_an_elliptic_curve_can_be_in_doubt() {
        let doubts = |key: &str, signature: &str, more: &str| {
            let text = r#"{"bomFormat":"CycloneDX","components":[
                {"type":"cryptographic-asset","name":"KEY","bom-ref":"key","cryptoProperties":
                    {"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                {"type":"cryptographic-asset","name":"SIGNATURE","bom-ref":"by","cryptoProperties":
                    {"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                {"type":"cryptographic-asset","name":"a.example",MORE"cryptoProperties":
                    {"assetType":"certificate","certificateProperties":{
                        "subjectName":"CN=a.example","subjectPublicKeyRef":"key",
                        "signatureAlgorithmRef":"by"}}}
            ]}"#;
            let text = text.replace("KEY", key).replace("SIGNATURE", signature);
            let found = read("a.json", &text.replace("MORE", more)).expect("a CBOM");
            found.seen[0].not_read.len()
        };
        let ours = r#""properties":[{"name":"ciphound:public","value":"true"}],"#;
        assert_eq!(doubts("RSA-2048", "SHA256withECDSA", ""), 1);
        assert_eq!(doubts("RSA-2048", "ECDSA-secp256r1-SHA-256", ""), 1);
        assert_eq!(doubts("RSA-2048", "SHA256withECDSA", ours), 0);
        assert_eq!(doubts("RSA-2048", "SHA256withRSA", ""), 0);
    }

    #[test]
    fn spellings_of_other_tools() {
        let rules = Rules::load().expect("rules");
        for (name, expected) in [
            ("RSA-PKCS1-1.5-SHA-256-2048", "RSA-2048 SHA-256"),
            ("RSA-PKCS1-1.5-SHA-512", "RSA SHA-512"),
            ("ECDSA-secp256r1-SHA-256", "P-256 SHA-256"),
            ("EC-secp256k1", "secp256k1"),
            ("AES128-CBC-PKCS5", "AES-128-CBC"),
            ("DESede/CBC", "3DES"),
            ("HMAC-SHA256", "SHA-256"),
            // Without its curve, it is still an elliptic curve.
            ("ECDSA-SHA256", "ECDSA SHA-256"),
            ("ECDH", "ECDH"),
            ("EC", "EC"),
            ("AES-128", "AES-128"),
            ("AES-GCM", "AES"),
            ("MGF1", ""),
        ] {
            let found = spell::uses(&rules, name, &Hints::default());
            let found: Vec<String> = found.into_iter().map(|(name, _)| name).collect();
            assert_eq!(found.join(" "), expected, "{name}");
        }
    }

    #[test]
    fn what_is_written_is_read_again() {
        for version in crate::report::cyclonedx::VERSIONS {
            let rules = Rules::load().expect("rules");
            let report = crate::report::cyclonedx::tests::report();
            let text = crate::report::cyclonedx::render(&report, &rules, version);
            let found = read("cbom.json", &text).expect("a CBOM");
            assert!(found.seen[0].not_read.is_empty(), "{:?}", found.seen[0]);
            let mut words = words(&found);
            words.sort();
            words.dedup();
            let expected = [
                "RSA-2048 signature",
                "TLS 1.3 protocol",
                "X25519MLKEM768 key exchange",
            ];
            assert_eq!(words, expected);
        }
    }
}
