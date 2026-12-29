//! The settings of Go.

use super::{File, Node, arguments, kind_is, last, parts};
use crate::model::Role;

pub fn read(node: &Node, file: &mut File) {
    match &*node.kind() {
        "call_expression" => call(node, file),
        // `tls.Config{MinVersion: x}`
        "keyed_element" => {
            if let [key, value] = &parts(node)[..] {
                setting(node, &inner(key).text(), &inner(value), file);
            }
        }
        // `config.MinVersion = x`
        "assignment_statement" => {
            let side = |name: &str| node.field(name).and_then(|list| parts(&list).pop());
            if let (Some(left), Some(value)) = (side("left"), side("right")) {
                setting(node, last(&left.text()), &value, file);
            }
        }
        _ => {}
    }
}

fn inner<'a>(node: &Node<'a>) -> Node<'a> {
    match kind_is(node, "literal_element") {
        true => parts(node).pop().unwrap_or_else(|| node.clone()),
        false => node.clone(),
    }
}

/// The elements of `[]uint16{…}`, or None for a variable.
fn elements<'a>(value: &Node<'a>) -> Option<Vec<Node<'a>>> {
    let body = value.field("body")?;
    Some(parts(&body).iter().map(inner).collect())
}

fn setting(node: &Node, name: &str, value: &Node, file: &mut File) {
    let written = node.text();
    let text = value.text();
    match name {
        "MinVersion" | "MaxVersion" => {
            let version = match &*text {
                "tls.VersionSSL30" => Some("SSL 3.0"),
                "tls.VersionTLS10" => Some("TLS 1.0"),
                "tls.VersionTLS11" => Some("TLS 1.1"),
                "tls.VersionTLS12" => Some("TLS 1.2"),
                "tls.VersionTLS13" => Some("TLS 1.3"),
                _ => None,
            };
            match version {
                Some(version) => file.add(node, version, Role::Protocol, &written),
                None if file.is_about_tls && text != "0" => file.doubt(node),
                None => {}
            }
        }
        "InsecureSkipVerify" => match &*text {
            "true" => file.add(node, "anonymous", Role::Signature, &written),
            "false" => {}
            _ => file.doubt(node),
        },
        "CurvePreferences" => match elements(value) {
            Some(elements) => {
                let names: Vec<String> = elements.iter().map(|it| it.text().into_owned()).collect();
                let names: Vec<&str> = names.iter().map(|name| last(name)).collect();
                file.groups(node, &names, &written);
            }
            None => file.doubt(node),
        },
        "CipherSuites" => match elements(value) {
            Some(elements) => {
                for element in elements {
                    suite(&element, file);
                }
            }
            None if text != "nil" => file.doubt(node),
            None => {}
        },
        _ => {}
    }
}

fn suite(element: &Node, file: &mut File) {
    let text = element.text();
    let name = last(&text);
    if !name.starts_with("TLS_") {
        return file.doubt(element);
    }
    for cipher in super::words::weak_ciphers(name) {
        file.add(element, cipher, Role::Encryption, name);
    }
    if name.starts_with("TLS_RSA_WITH_") {
        file.add(element, "RSA", Role::KeyExchange, name);
    }
}

fn call(node: &Node, file: &mut File) {
    let Some(function) = node.field("function") else {
        return;
    };
    let function = function.text();
    let arguments = arguments(node);
    let written = node.text();
    // `jwt.NewWithClaims(jwt.SigningMethodHS256, claims)`
    for argument in &arguments {
        let text = argument.text();
        if let Some(name) = text.strip_prefix("jwt.SigningMethod") {
            let name = if name == "None" { "none" } else { name };
            file.token(argument, name, &text);
        }
    }
    // What is hashed can be a secret: it is never shown.
    let hidden = || format!("{function}(…)");
    match &*function {
        "md5.New" | "md5.Sum" => file.add(node, "MD5", Role::Hash, &hidden()),
        "sha1.New" | "sha1.Sum" => file.add(node, "SHA-1", Role::Hash, &hidden()),
        "rsa.GenerateKey" => file.rsa(node, arguments.get(1).cloned(), &written),
        "ecdsa.GenerateKey" => {
            let curve = arguments.first().map(|curve| curve.text().into_owned());
            let name = curve.as_deref().and_then(|curve| match curve {
                "elliptic.P256()" => Some("P-256"),
                "elliptic.P384()" => Some("P-384"),
                "elliptic.P521()" => Some("P-521"),
                _ => None,
            });
            match name {
                Some(name) => file.add(node, name, Role::Signature, &written),
                None => file.doubt(node),
            }
        }
        "ed25519.GenerateKey" => file.add(node, "Ed25519", Role::Signature, &written),
        _ => {}
    }
}
