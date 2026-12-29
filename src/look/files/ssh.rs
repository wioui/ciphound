//! `sshd_config` and `ssh_config`.

use super::{Reading, code_of, is_template};
use crate::look::names::{self, Parts};
use crate::model::{Role, Seen, Service, Standing};

pub(super) fn is_config(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or("");
    let folder = parts.next().unwrap_or("");
    matches!(file, "sshd_config" | "ssh_config")
        || matches!(folder, "sshd_config.d" | "ssh_config.d")
        || folder == ".ssh" && file == "config"
}

/// The key exchanges that an OpenSSH client of today asks for, in its order.
const CLIENT_ORDER: [&str; 12] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

fn is_of_server(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or("");
    file == "sshd_config" || parts.next() == Some("sshd_config.d")
}

fn parts_of(key: &str) -> Option<fn(&str) -> Option<Parts>> {
    Some(match key {
        "kexalgorithms" => names::ssh_key_exchange,
        "hostkeyalgorithms"
        | "pubkeyacceptedalgorithms"
        | "pubkeyacceptedkeytypes"
        | "casignaturealgorithms" => names::ssh_host_key,
        "ciphers" => names::ssh_cipher,
        "macs" => names::ssh_mac,
        _ => return None,
    })
}

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let Some((key, value)) = code.split_once([' ', '\t', '=']) else {
            continue;
        };
        let Some(parts) = parts_of(&key.to_ascii_lowercase()) else {
            continue;
        };
        let value = value.trim_matches([' ', '\t', '=', '"']);
        if is_template(value) {
            reading.doubt(at, "a variable stands for this list");
            continue;
        }
        let (mark, list) = match value.chars().next() {
            Some(mark @ ('+' | '-' | '^')) => (Some(mark), value.get(1..).unwrap_or("")),
            _ => (None, value),
        };
        // These are taken out of the default list.
        if mark == Some('-') {
            continue;
        }
        let mut names: Vec<&str> = list.split(',').map(str::trim).collect();
        names.retain(|word| !word.is_empty() && !names::is_marker(word));
        let in_client_order = || {
            let place = |wanted: &&str| names.iter().position(|word| word == wanted);
            CLIENT_ORDER.iter().find_map(place)
        };
        let chosen = match (is_of_server(name), mark) {
            // In SSH the client decides: the first name of its own list that this server has.
            (true, None) => Some(in_client_order().unwrap_or(0)),
            // The list of the program stays, and a client of today finds its first name there.
            (true, Some(_)) | (false, Some('+')) => None,
            (false, _) => Some(0),
        };
        for (position, word) in names.iter().enumerate() {
            let Some(found) = parts(word) else {
                reading.doubt(at, &format!("ciphound does not know {word}"));
                continue;
            };
            let written = format!("{word} in: {code}");
            for (algorithm, role) in found {
                let is_chosen = role == Role::KeyExchange && chosen == Some(position);
                let standing = match is_chosen {
                    true => Standing::Chosen,
                    false => Standing::Written,
                };
                reading.add(at, &written, &algorithm, role, standing);
            }
        }
    }
    reading.seen("OpenSSH", Service::Ssh)
}
