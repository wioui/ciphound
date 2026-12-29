//! The system, and the few lines of the first screen.

use std::io::Read;

use crate::clean;
use crate::model::{Role, Seen, Service, Standing};
use crate::report::words;

pub fn title() -> &'static str {
    match cfg!(target_os = "macos") {
        true => "This Mac",
        false => "This machine",
    }
}

fn start_of(path: &str) -> String {
    let mut text = String::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(64 * 1024).read_to_string(&mut text);
    }
    text
}

fn version() -> Option<String> {
    if cfg!(target_os = "macos") {
        let text = start_of("/System/Library/CoreServices/SystemVersion.plist");
        let (_, rest) = text.split_once("<key>ProductVersion</key>")?;
        let (_, rest) = rest.split_once("<string>")?;
        let (version, _) = rest.split_once("</string>")?;
        return Some(format!("macOS {}", clean::text(version, 20)));
    }
    let text = start_of("/etc/os-release");
    let name = text
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
    Some(clean::text(name.trim_matches('"'), 60))
}

fn has_post_quantum(seen: &Seen) -> bool {
    let post_quantum = |written: &str| {
        written.contains("MLKEM") || written.starts_with("mlkem") || written.starts_with("sntrup")
    };
    seen.uses.iter().any(|found| {
        found.role == Role::KeyExchange
            && found.standing != Standing::Written
            && post_quantum(&found.written)
    })
}

/// The tools of the terminal come first in the list, one for each name.
fn offer(tools: &[Seen]) -> Option<String> {
    let mut named: Vec<&str> = Vec::new();
    let mut good: Vec<&str> = Vec::new();
    for tool in tools {
        let Some(name) = tool.program.as_deref() else {
            continue;
        };
        if !named.contains(&name) {
            named.push(name);
            if has_post_quantum(tool) {
                good.push(name);
            }
        }
    }
    let offers = if good.len() == 1 { "offers" } else { "offer" };
    (!good.is_empty()).then(|| {
        format!(
            "{} of your terminal {offers} post-quantum",
            words::listed(&good)
        )
    })
}

pub fn notes(tools: &[Seen], services: &[Seen]) -> Vec<(String, String)> {
    let mut notes = Vec::new();
    let mut add = |label: &str, text: String| notes.push((label.to_owned(), text));
    if let Some(text) = offer(tools) {
        add("Tools", text);
    }
    let ports: Vec<String> = services
        .iter()
        .map(|seen| {
            let what = match seen.service {
                Service::Ssh => names_of("SSH", seen),
                _ => names_of("TLS", seen),
            };
            format!("port {} with {what}", seen.place.port)
        })
        .collect();
    if !ports.is_empty() {
        add("Listens", words::a_few(&ports, 3));
    }
    if let Some(version) = version() {
        add("System", version);
    }
    // Red Hat and Amazon Linux choose for all programs in one place.
    let policy = start_of("/etc/crypto-policies/config");
    let policy = policy.lines().find(|line| !line.starts_with('#'));
    if let Some(policy) = policy.filter(|policy| !policy.trim().is_empty()) {
        add("Policy", clean::text(policy, 60));
    }
    notes
}

/// "TLS", or "TLS (nginx)" when the program is known.
fn names_of(service: &str, seen: &Seen) -> String {
    match &seen.program {
        Some(program) => format!("{service} ({program})"),
        None => service.to_owned(),
    }
}
