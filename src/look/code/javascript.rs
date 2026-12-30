//! The settings of JavaScript and TypeScript.

use super::{File, Node, arguments, kind_is, last, libraries, literal, parts};
use crate::model::Role;

pub fn read(node: &Node, file: &mut File) {
    match &*node.kind() {
        "call_expression" => call(node, file),
        "import_statement" => import(node, file),
        // `CryptoJS.RC4.encrypt(…)`, `CryptoJS.MD5(…)`
        "member_expression" => {
            let text = node.text();
            if text.len() < 200
                && let Some(name) = text.strip_prefix("CryptoJS.")
                && let Some((algorithm, role)) = libraries::weak(name)
            {
                file.add(node, algorithm, role, &text);
            }
        }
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

/// `import md5 from 'md5'`, `import { RC4 } from 'crypto-js'`.
fn import(node: &Node, file: &mut File) {
    let Some(path) = node.field("source").and_then(|source| literal(&source)) else {
        return;
    };
    if let Some(found) = libraries::of_import(&path) {
        file.import(node, found, &format!("import '{path}'"));
    }
    if path != "crypto-js" && !path.starts_with("@noble/hashes") {
        return;
    }
    // import_clause, named_imports, import_specifier.
    let clauses = parts(node).into_iter().flat_map(|clause| parts(&clause));
    for name in clauses.flat_map(|names| parts(&names)) {
        let name = name.field("name").unwrap_or(name);
        if let Some(found) = libraries::weak(&name.text()) {
            let written = format!("import {{ {} }} from '{path}'", name.text());
            file.import(node, found, &written);
        }
    }
}

fn setting(node: &Node, name: &str, value: &Node, file: &mut File) {
    let written = node.text();
    let text = literal(value);
    match name {
        "rejectUnauthorized" | "strictSSL" if value.text() == "false" => {
            off(node, &written, file);
        }
        "rejectUnauthorized" if value.text() != "true" => file.doubt(node),
        "NODE_TLS_REJECT_UNAUTHORIZED" if text.as_deref().unwrap_or(&value.text()) == "0" => {
            off(node, &written, file);
        }
        // The last ones are for the whole program: `tls.DEFAULT_MIN_VERSION = 'TLSv1'`.
        "minVersion"
        | "maxVersion"
        | "secureProtocol"
        | "DEFAULT_MIN_VERSION"
        | "DEFAULT_MAX_VERSION" => match text.as_deref() {
            Some(text) => match version(text) {
                Some(version) => file.add(node, version, Role::Protocol, &written),
                None if is_any_version(text) || !file.is_about_tls => {}
                None => file.unknown(node, text),
            },
            None if file.is_about_tls => file.doubt(node),
            None => {}
        },
        "ciphers" | "DEFAULT_CIPHERS" => match text {
            Some(list) => file.ciphers(node, &list, &written),
            None if file.is_about_tls => file.doubt(node),
            None => {}
        },
        "ecdhCurve" | "DEFAULT_ECDH_CURVE" => match text {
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

/// "TLSv1", and "TLSv1_method", "TLSv1_client_method" and "TLSv1_server_method".
fn version(text: &str) -> Option<&'static str> {
    Some(match of_method(text) {
        "SSLv3" => "SSL 3.0",
        "TLSv1" => "TLS 1.0",
        "TLSv1.1" | "TLSv1_1" => "TLS 1.1",
        "TLSv1.2" | "TLSv1_2" => "TLS 1.2",
        "TLSv1.3" => "TLS 1.3",
        _ => return None,
    })
}

fn of_method(text: &str) -> &str {
    let text = text.strip_suffix("_method").unwrap_or(text);
    let side = text.strip_suffix("_client");
    side.or_else(|| text.strip_suffix("_server"))
        .unwrap_or(text)
}

/// The method of OpenSSL that takes what both sides have. "SSLv23" is its old name.
fn is_any_version(text: &str) -> bool {
    text.is_empty() || ["TLS", "SSLv23"].contains(&of_method(text))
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
        // The key of an HMAC is the second argument: only the name is shown.
        "createHash" | "createHmac" => match first {
            Some(name) => file.hash(node, &name, &format!("{function}('{name}')")),
            None => file.doubt(node),
        },
        // `crypto.subtle.digest('SHA-1', data)`. Another `digest` has the name of an encoding.
        "digest" if function.contains("subtle") => match first {
            Some(name) => file.hash(node, &name, &format!("{function}('{name}')")),
            None => file.doubt(node),
        },
        // `require('md5')` and `import('md5')`
        "require" | "import" => {
            if let Some((path, found)) =
                first.and_then(|path| libraries::of_import(&path).map(|found| (path, found)))
            {
                file.import(node, found, &format!("{function}('{path}')"));
            }
        }
        // The key is in the other arguments: only the name is shown.
        "createCipheriv" | "createDecipheriv" => match first {
            Some(name) => {
                let written = format!("{function}('{name}')");
                match cipher(&name.to_ascii_lowercase()) {
                    Some(algorithm) => file.add(node, algorithm, Role::Encryption, &written),
                    None => file.unknown(node, &name),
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
        "aes-128-gcm" | "id-aes128-gcm" => "AES-128-GCM",
        "aes-256-gcm" | "id-aes256-gcm" => "AES-256-GCM",
        "aes-128-cbc" | "aes128" => "AES-128-CBC",
        "aes-192-cbc" | "aes192" => "AES-192-CBC",
        "aes-256-cbc" | "aes256" => "AES-256-CBC",
        "aes-128-ctr" => "AES-128-CTR",
        "aes-192-ctr" => "AES-192-CTR",
        "aes-256-ctr" => "AES-256-CTR",
        "chacha20-poly1305" => "ChaCha20-Poly1305",
        _ if name.starts_with("aes") => "AES",
        _ => return libraries::weak(name).map(|(name, _)| name),
    })
}
