//! The settings of Python.

use super::{File, Node, arguments, kind_is, last, libraries, literal, parts};
use crate::model::Role;

pub fn read(node: &Node, file: &mut File) {
    match &*node.kind() {
        "call" => call(node, file),
        "import_statement" | "import_from_statement" => import(node, file),
        "attribute" | "identifier" => member(node, file),
        // `def connect(version=ssl.PROTOCOL_TLSv1):`
        "default_parameter" | "typed_default_parameter" => {
            if let (Some(name), Some(value)) = (node.field("name"), node.field("value")) {
                setting(node, &name.text(), &value, file);
            }
        }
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

/// The libraries of cryptography, by the start of their names.
const PACKAGES: [&str; 5] = ["Crypto", "Cryptodome", "cryptography", "hashlib", "passlib"];

/// `from Crypto.Cipher import ARC4`, `import Crypto.Cipher.DES`, `from hashlib import md5 as h`.
fn import(node: &Node, file: &mut File) {
    let module = node.field("module_name");
    let module = module.map(|module| module.text().into_owned());
    for part in parts(node) {
        // "as" gives another name to what is imported.
        let name = part.field("name").unwrap_or(part).text().into_owned();
        if name.len() > 200 {
            continue;
        }
        let path = match &module {
            Some(module) if *module == name => continue,
            Some(module) => format!("{module}.{name}"),
            None => name,
        };
        let package = path.split('.').next().unwrap_or_default();
        if !PACKAGES.contains(&package) {
            continue;
        }
        // `from Crypto.Cipher.ARC4 import new`
        let mut names = path.rsplit('.').take(2);
        if let Some(found) = names.find_map(libraries::weak) {
            file.import(node, found, &format!("import {path}"));
        }
    }
}

/// `hashlib.sha1` given to `hmac`, `algorithms.TripleDES`, `hashes.SHA1`: a call, or only a name.
fn member(node: &Node, file: &mut File) {
    let text = node.text();
    if text.len() > 200 {
        return;
    }
    if let Some(what) = old_constant(&text)
        && is_somewhere_else(node)
    {
        return file.named(node, what);
    }
    let mut names = text.rsplit('.');
    let (name, module) = (names.next().unwrap_or(""), names.next().unwrap_or(""));
    if ["hashlib", "algorithms", "hashes", "Cipher", "Hash"].contains(&module)
        && let Some((algorithm, role)) = libraries::weak(name)
    {
        file.add(node, algorithm, role, &text);
    }
}

/// What an old constant of `ssl` stands for. `~ssl.OP_NO_TLSv1` turns the old version on again.
fn old_constant(text: &str) -> Option<&'static str> {
    let name = last(text);
    if let Some(version) = version(text) {
        return ["SSL 3.0", "TLS 1.0", "TLS 1.1"]
            .into_iter()
            .find(|old| *old == version);
    }
    match name {
        "CERT_NONE" => Some("CERT_NONE"),
        "OP_NO_SSLv3" => Some("SSL 3.0"),
        "OP_NO_TLSv1" => Some("TLS 1.0"),
        "OP_NO_TLSv1_1" => Some("TLS 1.1"),
        _ => None,
    }
}

/// Not in a setting or in a call that says what is done with it, and not only compared.
fn is_somewhere_else(node: &Node) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if last(&node.text()).starts_with("OP_NO_") {
        return kind_is(&parent, "unary_operator") && parent.text().starts_with('~');
    }
    match &*parent.kind() {
        "dictionary"
        | "list"
        | "tuple"
        | "set"
        | "return_statement"
        | "conditional_expression"
        | "boolean_operator"
        | "expression_list"
        | "lambda" => true,
        "pair" => parent
            .field("value")
            .is_some_and(|value| value.range() == node.range()),
        "argument_list" => {
            let function = parent.parent().and_then(|call| call.field("function"));
            let function = function.map(|function| function.text().into_owned());
            function.is_some_and(|function| {
                !["SSLContext", "wrap_socket"].contains(&last(&function))
                    && !super::only_shows(&function)
            })
        }
        _ => false,
    }
}

fn setting(node: &Node, name: &str, value: &Node, file: &mut File) {
    let written = node.text();
    constant(node, value, || written.clone().into_owned(), file);
    let text = value.text();
    // A text is the path of a list of authorities, and `certifi` has the usual one.
    let is_clear =
        ["True", "False", "None", "certifi.where()"].contains(&&*text) || literal(value).is_some();
    match name {
        "check_hostname" if text == "False" => off(node, &written, file),
        "check_hostname" if text != "True" && file.is_about_tls => file.doubt(node),
        "verify" if text == "False" && is_about_a_server(node) => off(node, &written, file),
        "verify" if !is_clear && is_about_a_server(node) => file.doubt(node),
        "verify_ssl" | "ssl_verify" | "verify_certs" | "validate_certs" if text == "False" => {
            off(node, &written, file);
        }
        "disable_ssl_certificate_validation" if text == "True" => off(node, &written, file),
        // `TCPConnector(ssl=False)` of aiohttp does not check, and uses TLS.
        "ssl" if text == "False" && called(node).is_some_and(|it| last(&it) == "TCPConnector") => {
            off(node, &written, file);
        }
        "cert_reqs" if literal(value).as_deref() == Some("CERT_NONE") => off(node, &written, file),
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
    if let Some(version) = version(&text) {
        file.add(node, version, Role::Protocol, &written());
    } else if last(&text) == "CERT_NONE" || text == "ssl._create_unverified_context" {
        off(node, &written(), file);
    }
}

/// The version of a constant of `ssl`.
fn version(text: &str) -> Option<&'static str> {
    match last(text) {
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
            Some(name) => file.hash(node, &name, &format!("hashlib.new('{name}')")),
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
        // `ARC4.new(key)`, `MD5.new(data)`
        _ if function.ends_with(".new") && function.len() < 200 => {
            let name = last(function.trim_end_matches(".new"));
            if let Some((algorithm, role)) = libraries::weak(name) {
                file.add(node, algorithm, role, &hidden());
            }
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
