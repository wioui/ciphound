//! The settings of JavaScript and TypeScript.

use super::{File, Node, arguments, kind_is, last, literal, parts};
use crate::model::Role;

pub fn read(node: &Node, file: &mut File) {
    match &*node.kind() {
        "call_expression" => call(node, file),
        "pair" => {
            if let (Some(key), Some(value)) = (node.field("key"), node.field("value")) {
                let name = literal(&key).unwrap_or_else(|| key.text().into_owned());
                setting(node, &name, &value, file);
            }
        }
        "assignment_expression" => {
            if let (Some(left), Some(value)) = (node.field("left"), node.field("right")) {
                // `process.env['NAME']` and `process.env.NAME`
                let name = match left.field("index").and_then(|index| literal(&index)) {
                    Some(name) => name,
                    None => last(&left.text()).to_owned(),
                };
                setting(node, &name, &value, file);
            }
        }
        _ => {}
    }
}

fn setting(node: &Node, name: &str, value: &Node, file: &mut File) {
    let written = node.text();
    let text = literal(value);
    match name {
        "rejectUnauthorized" if value.text() == "false" => off(node, &written, file),
        "NODE_TLS_REJECT_UNAUTHORIZED" if text.as_deref().unwrap_or(&value.text()) == "0" => {
            off(node, &written, file);
        }
        "minVersion" | "maxVersion" | "secureProtocol" => match text.as_deref() {
            Some(text) => {
                if let Some(version) = version(text) {
                    file.add(node, version, Role::Protocol, &written);
                }
            }
            None if file.is_about_tls => file.doubt(node),
            None => {}
        },
        "ciphers" => match text {
            Some(list) => file.ciphers(node, &list, &written),
            None if file.is_about_tls => file.doubt(node),
            None => {}
        },
        "ecdhCurve" => match text {
            Some(list) => {
                let names: Vec<&str> = list.split(':').take(20).collect();
                file.groups(node, &names, &written);
            }
            None => file.doubt(node),
        },
        "alg" => {
            if let Some(name) = text {
                file.token(node, &name, &written);
            }
        }
        "algorithm" | "algorithms" if is_in_token_call(node) => {
            let values = match kind_is(value, "array") {
                true => parts(value),
                false => vec![value.clone()],
            };
            for value in values {
                match literal(&value) {
                    Some(name) => file.token(node, &name, &written),
                    None => file.doubt(node),
                }
            }
        }
        _ => {}
    }
}

fn version(text: &str) -> Option<&'static str> {
    Some(match text {
        "SSLv3_method" => "SSL 3.0",
        "TLSv1" | "TLSv1_method" => "TLS 1.0",
        "TLSv1.1" | "TLSv1_1_method" => "TLS 1.1",
        "TLSv1.2" | "TLSv1_2_method" => "TLS 1.2",
        "TLSv1.3" => "TLS 1.3",
        _ => return None,
    })
}

fn off(node: &Node, written: &str, file: &mut File) {
    file.add(node, "anonymous", Role::Signature, written);
}

/// pair, object, arguments, call.
fn is_in_token_call(node: &Node) -> bool {
    let call = node.parent().and_then(|object| object.parent()?.parent());
    let function = call.and_then(|call| call.field("function"));
    function.is_some_and(|it| {
        let name = it.text().to_ascii_lowercase();
        name.contains("jwt") || name.contains("jws")
    })
}

fn call(node: &Node, file: &mut File) {
    let Some(function) = node.field("function") else {
        return;
    };
    let function = function.text();
    let arguments = arguments(node);
    let first = arguments.first().and_then(literal);
    match last(&function) {
        "createHash" => match first {
            Some(name) => {
                let written = format!("{function}('{name}')");
                match name.to_ascii_lowercase().as_str() {
                    "md5" => file.add(node, "MD5", Role::Hash, &written),
                    "sha1" | "sha-1" => file.add(node, "SHA-1", Role::Hash, &written),
                    _ => {}
                }
            }
            None => file.doubt(node),
        },
        // The key is in the other arguments: only the name is shown.
        "createCipheriv" | "createDecipheriv" => match first {
            Some(name) => {
                let written = format!("{function}('{name}')");
                if let Some(algorithm) = cipher(&name.to_ascii_lowercase()) {
                    file.add(node, algorithm, Role::Encryption, &written);
                }
            }
            None => file.doubt(node),
        },
        "generateKeyPair" | "generateKeyPairSync" => {
            let option = |wanted: &str| {
                let pairs = parts(arguments.get(1)?);
                pairs.into_iter().find_map(|pair| {
                    let key = pair.field("key")?;
                    (key.text() == wanted)
                        .then(|| pair.field("value"))
                        .flatten()
                })
            };
            // The options can hold a passphrase: only the name is shown.
            let name = first.as_deref().unwrap_or_default();
            let written = format!("{function}('{name}')");
            match first.as_deref() {
                Some("rsa" | "rsa-pss") => file.rsa(node, option("modulusLength"), &written),
                Some("ec") => {
                    let curve = option("namedCurve").and_then(|curve| literal(&curve));
                    match curve.as_deref().and_then(super::words::group) {
                        Some(name) => file.add(node, name, Role::Signature, &written),
                        None => file.doubt(node),
                    }
                }
                Some("dsa") => file.add(node, "DSA", Role::Signature, &written),
                Some("ed25519") => file.add(node, "Ed25519", Role::Signature, &written),
                Some(_) => {}
                None => file.doubt(node),
            }
        }
        _ => {}
    }
}

fn cipher(name: &str) -> Option<&'static str> {
    Some(match name {
        "aes-128-gcm" => "AES-128-GCM",
        "aes-256-gcm" => "AES-256-GCM",
        "aes-128-cbc" | "aes128" => "AES-128-CBC",
        "aes-256-cbc" | "aes256" => "AES-256-CBC",
        "chacha20-poly1305" => "ChaCha20-Poly1305",
        "rc4" => "RC4",
        "des-ede3" | "des-ede3-cbc" | "des3" => "3DES",
        "des-cbc" | "des-ecb" => "DES",
        _ => return None,
    })
}
