//! What ciphound prints for every server, compared with the texts in `tests/saved`.
//!
//! After a change that you want, write them again and read the difference in git:
//!
//!     SAVE=1 cargo test --test servers saved

use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

use ciphound::model::{Report, Subject};
use ciphound::report::terminal::{self, Screen};
use ciphound::report::{data, html};

use crate::{RULES, SERVERS, ask, report};

const PLAIN: Screen = Screen {
    width: 80,
    height: 24,
    color: false,
    ascii_only: false,
    everything: false,
    whippet: false,
};
/// Everything about a server is long: these show each kind of answer once.
const WITH_ALL: [&str; 9] = [
    "old.example",
    "split.example",
    "p256.example",
    "cuts-new.example",
    "ssh-policy.example",
    "ssh-odd.example",
    "shop.edge.example",
    "club.edge.example",
    "dh2048-also.example",
];
const WITH_JSON: [&str; 4] = [
    "old.example",
    "lost.example",
    "git.cloud.example",
    "nothing.example",
];

#[test]
fn every_server_prints_what_was_saved() {
    let mut changed: Vec<String> = Vec::new();
    for server in SERVERS.iter() {
        // The answers to these are in a table: see `questions.rs`.
        let is_lab = ["kx-", "rt-", "pv-"];
        if !is_lab.iter().any(|start| server.host.starts_with(start)) {
            changed.extend(check(&server.host, &printed(&server.host)));
        }
    }
    let colours = colours();
    changed.extend(check("colours", &colours));
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

fn printed(host: &str) -> String {
    let mut text = String::new();
    let mut add = |options: &str, printed: String| {
        write!(text, "$ ciphound {host}{options}\n{printed}\n").expect("a text");
    };
    let report = ask(host);
    match &report {
        Ok(report) => {
            let screen = render(report, PLAIN);
            fits(host, &screen);
            add("", screen);
            if WITH_ALL.contains(&host) {
                let everything = Screen {
                    everything: true,
                    ..PLAIN
                };
                add(" --all", render(report, everything));
            }
        }
        Err(error) => add(
            "",
            format!("ciphound: {}\n  {}\n", error.message, error.hint),
        ),
    }
    if WITH_JSON.contains(&host) {
        let json = match &report {
            Ok(report) => data::to_dict(report, &RULES),
            Err(error) => data::error_dict(error),
        };
        add(" --json", data::to_json(&json));
    }
    text
}

/// "TLS uses X25519, and not post-quantum" says what a connection got. The doubt next to it is about
/// a client that offers nothing else, and it says so.
#[test]
fn a_known_key_exchange_is_not_in_doubt() {
    let mut hosts = Vec::new();
    for server in SERVERS.iter() {
        let Ok(report) = ask(&server.host) else {
            continue;
        };
        let mut doubts = report.ports.iter().flat_map(|port| &port.seen.not_read);
        if !doubts.any(|doubt| doubt.what == Subject::PostQuantum) {
            continue;
        }
        hosts.push(server.host.trim_end_matches(".example"));
        let everything = Screen {
            everything: true,
            ..PLAIN
        };
        let page = html::render(&report, &RULES);
        for (text, expected) in [
            (
                render(&report, PLAIN),
                "if it accepts post-quantum when nothing else is offered: ",
            ),
            (
                render(&report, everything),
                "accepts post-quantum when nothing else is offered: ",
            ),
            (page, "accepts post-quantum when nothing else is offered: "),
        ] {
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(text.contains(expected), "{}: {text}", server.host);
            for wrong in ["Can't tell post-quantum", "post-quantum of "] {
                assert!(!text.contains(wrong), "{}: {wrong}", server.host);
            }
        }
        // For a program, the name does not change.
        let json = data::to_json(&data::to_dict(&report, &RULES));
        assert!(
            json.contains("\"what\": \"post-quantum\""),
            "{}",
            server.host
        );
    }
    assert_eq!(hosts.join(" "), "cuts-new old weak");
}

fn render(report: &Report, screen: Screen) -> String {
    terminal::render(report, &RULES, screen)
}

/// The first screen: 80 columns, 24 lines with the command and the prompt, and three changes.
fn fits(host: &str, screen: &str) {
    assert!(screen.lines().count() <= 22, "{host}:\n{screen}");
    for line in screen.lines() {
        assert!(line.chars().count() <= 80, "{host}: {line}");
    }
    let changes = screen
        .lines()
        .filter(|line| line.starts_with("     Change "))
        .count();
    assert!(changes <= 3, "{host}:\n{screen}");
}

/// One screen with its colours, and one with the whippet.
fn colours() -> String {
    let screen = Screen {
        color: true,
        whippet: true,
        ..PLAIN
    };
    let hosts = ["www.example", "old.example", "git.cloud.example"];
    let screens = hosts.map(|host| render(&report(host), screen));
    screens.concat().replace('\x1b', "ESC")
}

/// The first line that is not what was saved.
fn check(name: &str, found: &str) -> Option<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/saved");
    let name = name.trim_end_matches(".example");
    let saved = folder.join(format!("{name}.txt"));
    if env::var_os("SAVE").is_some() {
        fs::create_dir_all(&folder).expect("a folder");
        fs::write(&saved, found).expect("a saved text");
        return None;
    }
    let expected = fs::read_to_string(&saved).unwrap_or_default();
    if expected == found {
        return None;
    }
    let mut lines = expected.lines().zip(found.lines()).enumerate();
    let different = lines.find(|(_, (old, new))| old != new);
    Some(match different {
        Some((at, (old, new))) => format!("{name}, line {}:\n  - {old}\n  + {new}", at + 1),
        None => format!("{name}: one text is longer than the other"),
    })
}
