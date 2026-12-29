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
        let mut is_first = mark != Some('+');
        // A name of a post-quantum exchange wins over the first one.
        let mut names: Vec<&str> = list.split(',').map(str::trim).collect();
        names.retain(|word| !word.is_empty() && !names::is_marker(word));
        let quantum = names
            .iter()
            .position(|word| word.starts_with("mlkem") || word.starts_with("sntrup"));
        for (position, word) in names.iter().enumerate() {
            let Some(found) = parts(word) else {
                reading.doubt(at, &format!("ciphound does not know {word}"));
                continue;
            };
            let written = format!("{word} in: {code}");
            for (algorithm, role) in found {
                let is_chosen =
                    role == Role::KeyExchange && is_first && position == quantum.unwrap_or(0);
                let standing = match is_chosen {
                    true => Standing::Chosen,
                    false => Standing::Written,
                };
                reading.add(at, &written, &algorithm, role, standing);
            }
            is_first &= mark != Some('+');
        }
    }
    reading.seen("OpenSSH", Service::Ssh)
}
