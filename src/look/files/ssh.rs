//! `sshd_config` and `ssh_config`.

use std::sync::LazyLock;

use super::{Reading, code_of, is_template};
use crate::clean;
use crate::look::names::{self, Parts};
use crate::model::{Role, Seen, Service, Standing};
use crate::rules::Rules;

pub(super) fn is_config(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or("");
    let folder = parts.next().unwrap_or("");
    matches!(file, "sshd_config" | "ssh_config")
        || matches!(folder, "sshd_config.d" | "ssh_config.d")
        || folder == ".ssh" && file == "config"
}

/// The key exchanges that the `ssh` of today asks for, in its order: the `[[client]]` of
/// `rules/products/openssh.toml`.
static CLIENT_ORDER: LazyLock<Vec<String>> = LazyLock::new(|| {
    let rules = Rules::load();
    rules.map_or_else(|_| Vec::new(), |rules| rules.client.key_exchanges)
});

/// The servers that each block of a client is for, from its line: "Host github.com". A block that
/// names the real host, with `HostName`, is for this one.
fn blocks(text: &str) -> Vec<(usize, String)> {
    let mut blocks: Vec<(usize, String)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let code = code_of(line);
        let Some((key, value)) = code.split_once([' ', '\t', '=']) else {
            continue;
        };
        let value = value.trim_matches([' ', '\t', '=']).replace('"', "");
        match key.to_ascii_lowercase().as_str() {
            "host" if value.split_whitespace().any(|name| name == "*") && !value.contains('!') => {
                blocks.push((index + 1, String::new()));
            }
            "host" => blocks.push((index + 1, clean::text(&value, 200))),
            // "Match host github.com user me". Another condition can be for every server.
            "match" => {
                let mut words = value.split_whitespace();
                let host = words.find(|word| ["host", "originalhost"].contains(word));
                let names = host.and_then(|_| words.next()).unwrap_or_default();
                blocks.push((index + 1, clean::text(&names.replace(',', " "), 200)));
            }
            "hostname" if !value.contains('%') => {
                if let Some((_, visits)) = blocks.last_mut().filter(|(_, it)| !it.is_empty()) {
                    *visits = clean::text(&value, 200);
                }
            }
            _ => {}
        }
    }
    blocks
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
    let is_server = names::is_sshd(name);
    let blocks = match is_server {
        true => Vec::new(),
        false => blocks(text),
    };
    for (at, line) in text.lines().enumerate() {
        let (at, code) = (at + 1, code_of(line));
        let Some((key, value)) = code.split_once([' ', '\t', '=']) else {
            continue;
        };
        let block = blocks.iter().rev().find(|(start, _)| *start < at);
        reading.visits = block.map_or(String::new(), |(_, visits)| visits.clone());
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
            let place = |wanted: &String| names.iter().position(|word| word == wanted);
            CLIENT_ORDER.iter().find_map(place)
        };
        let chosen = match (is_server, mark) {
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
