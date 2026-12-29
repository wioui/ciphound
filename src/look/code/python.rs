//! The settings of Python.

use super::{File, Node, arguments, kind_is, last, literal, parts};
use crate::model::Role;

pub fn read(node: &Node, file: &mut File) {
    match &*node.kind() {
        "call" => call(node, file),
        "keyword_argument" => {
            if let (Some(name), Some(value)) = (node.field("name"), node.field("value")) {
                setting(node, &name.text(), &value, file);
            }
        }
        "assignment" => {
            if let (Some(left), Some(value)) = (node.field("left"), node.field("right")) {
                setting(node, last(&left.text()), &value, file);
            }
        }
        "pair" => {
            let key = node.field("key").and_then(|key| literal(&key));
            if let (Some("alg"), Some(value)) = (key.as_deref(), node.field("value"))
                && let Some(value) = literal(&value)
            {
                file.token(node, &value, &node.text());
            }
        }
        _ => {}
    }
}

fn setting(node: &Node, name: &str, value: &Node, file: &mut File) {
    let written = node.text();
    constant(node, value, || written.clone().into_owned(), file);
    let text = value.text();
    match name {
        "check_hostname" if text == "False" => off(node, &written, file),
        "verify" if text == "False" && is_about_a_server(node) => off(node, &written, file),
        "minimum_version" | "maximum_version" if !text.contains("TLSVersion.") => {
            if text != "None" && literal(value).is_none() && file.is_about_tls {
                file.doubt(node);
            }
        }
        "algorithm" | "algorithms" if is_in_token_call(node) => {
            let values = match kind_is(value, "list") || kind_is(value, "tuple") {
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

/// A constant of `ssl` that is set, or given to a call. A comparison is not one.
fn constant(node: &Node, value: &Node, written: impl FnOnce() -> String, file: &mut File) {
    if !kind_is(value, "attribute") && !kind_is(value, "identifier") {
        return;
    }
    let text = value.text();
    // No constant of `ssl` is this long, and a hostile chain costs too much to read.
    if text.len() > 200 {
        return;
    }
    let name = last(&text);
    let version = match name {
        "PROTOCOL_SSLv3" => Some("SSL 3.0"),
        "PROTOCOL_TLSv1" => Some("TLS 1.0"),
        "PROTOCOL_TLSv1_1" => Some("TLS 1.1"),
        "PROTOCOL_TLSv1_2" => Some("TLS 1.2"),
        _ if !text.contains("TLSVersion.") => None,
        "SSLv3" => Some("SSL 3.0"),
        "TLSv1" => Some("TLS 1.0"),
        "TLSv1_1" => Some("TLS 1.1"),
        "TLSv1_2" => Some("TLS 1.2"),
        "TLSv1_3" => Some("TLS 1.3"),
        _ => None,
    };
    if let Some(version) = version {
        file.add(node, version, Role::Protocol, &written());
    } else if name == "CERT_NONE" || text == "ssl._create_unverified_context" {
        off(node, &written(), file);
    }
}

fn off(node: &Node, written: &str, file: &mut File) {
    file.add(node, "anonymous", Role::Signature, written);
}

/// The name of the function of the call that holds this argument.
fn called(node: &Node) -> Option<String> {
    let call = node.parent()?.parent()?;
    kind_is(&call, "call").then(|| call.field("function").map(|it| it.text().into_owned()))?
}

/// `verify=False` is also a word of other libraries: only the calls of a network client count.
fn is_about_a_server(node: &Node) -> bool {
    let Some(function) = called(node) else {
        // `session.verify = False`
        return kind_is(node, "assignment")
            && node
                .field("left")
                .is_some_and(|left| kind_is(&left, "attribute"));
    };
    let names = [
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "stream",
        "send",
        "client",
        "resource",
        "Client",
        "AsyncClient",
        "HTTPTransport",
        "AsyncHTTPTransport",
    ];
    !function.starts_with("jwt.") && names.contains(&last(&function))
}

fn is_in_token_call(node: &Node) -> bool {
    called(node).is_some_and(|function| function.contains("jwt") || function.contains("jws"))
}

fn call(node: &Node, file: &mut File) {
    let Some(function) = node.field("function") else {
        return;
    };
    let function = function.text();
    let arguments = arguments(node);
    let first = arguments.first();
    let written = node.text();
    // Elsewhere, such as in `assertEqual`, a constant is only compared or shown.
    if ["SSLContext", "wrap_socket"].contains(&last(&function)) {
        for argument in &arguments {
            let written = || format!("{function}({})", argument.text());
            constant(node, argument, written, file);
        }
    }
    let keyword = |wanted: &str| {
        arguments.iter().find_map(|argument| {
            let name = argument.field("name")?;
            (name.text() == wanted)
                .then(|| argument.field("value"))
                .flatten()
        })
    };
    let positional = |index: usize| {
        arguments
            .get(index)
            .filter(|it| !kind_is(it, "keyword_argument"))
            .cloned()
    };
    // What is hashed can be a secret: it is never shown. Made only when needed: a long chain of
    // calls has a long name at each step.
    let hidden = || format!("{function}(…)");
    match &*function {
        "hashlib.md5" => file.add(node, "MD5", Role::Hash, &hidden()),
        "hashlib.sha1" => file.add(node, "SHA-1", Role::Hash, &hidden()),
        "hashlib.new" => match first.and_then(literal) {
            Some(name) => {
                let written = format!("hashlib.new('{name}')");
                match name.to_ascii_lowercase().as_str() {
                    "md5" => file.add(node, "MD5", Role::Hash, &written),
                    "sha1" => file.add(node, "SHA-1", Role::Hash, &written),
                    _ => {}
                }
            }
            None => file.doubt(node),
        },
        "ssl.SSLContext" => {
            let is_clear = first.is_none_or(|first| first.text().contains("PROTOCOL_"));
            if !is_clear {
                file.doubt(node);
            }
        }
        "ssl._create_unverified_context" => off(node, &written, file),
        "rsa.generate_private_key" => {
            let size = keyword("key_size").or_else(|| positional(1));
            file.rsa(node, size, &written);
        }
        "RSA.generate" => {
            let size = keyword("bits").or_else(|| positional(0));
            file.rsa(node, size, &written);
        }
        "dsa.generate_private_key" | "DSA.generate" => {
            file.add(node, "DSA", Role::Signature, &written);
        }
        "ec.generate_private_key" => {
            let curve = keyword("curve").or_else(|| positional(0));
            let curve = curve.map(|curve| curve.text().into_owned());
            let name = curve
                .as_deref()
                .map(|curve| last(curve.trim_end_matches("()")));
            match name.and_then(super::words::group) {
                Some(name) => file.add(node, name, Role::Signature, &written),
                None => file.doubt(node),
            }
        }
        "ed25519.Ed25519PrivateKey.generate" | "Ed25519PrivateKey.generate" => {
            file.add(node, "Ed25519", Role::Signature, &written);
        }
        _ if function.ends_with(".set_ciphers") => match first.and_then(literal) {
            Some(list) => file.ciphers(node, &list, &written),
            None => file.doubt(node),
        },
        _ if function.ends_with(".set_ecdh_curve") => match first.and_then(literal) {
            Some(name) => file.groups(node, &[name.as_str()], &written),
            None => file.doubt(node),
        },
        _ => {}
    }
}
