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
use ciphound::report::{data, html, many, words};

use serde_json::json;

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

/// A profile says more, and a small terminal shows less: neither hides the day of a refusal.
#[test]
fn the_day_of_a_refusal_is_always_on_the_screen() {
    let reports = SERVERS.iter().filter_map(|server| ask(&server.host).ok());
    let mut count = 0;
    for mut report in reports {
        let refusals = report.events.iter().filter(|event| event.is_refusal);
        let days: Vec<String> = refusals.map(|event| words::short_day(event.day)).collect();
        for profile in [None, Some("eu"), Some("nist"), Some("cnsa2")] {
            if let Some(name) = profile {
                report.mismatches = ciphound::profile::check(&report, name).expect("a profile");
                report.profile = Some(name.to_owned());
            }
            for height in [1, 24, 40, usize::MAX] {
                let text = render(&report, Screen { height, ..PLAIN });
                for day in &days {
                    assert!(text.contains(day), "{day}, {profile:?}, {height}:\n{text}");
                    count += 1;
                }
            }
        }
    }
    assert!(count > 0);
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

/// Many places in one run: the worst comes first, and one that does not answer hides no other.
#[test]
fn many_places_have_one_answer_each() {
    let hosts = [
        "good.example",
        "old.example",
        "nothing.example",
        "p256-short.example",
        "cuts-new.example",
        "p256.example",
        "git.cloud.example",
    ];
    let asked: Vec<many::Asked<'_>> = hosts.iter().map(|host| (*host, ask(host))).collect();
    let text = many::to_terminal(&asked, &RULES, PLAIN);
    assert!(
        text.lines().all(|line| line.chars().count() <= 80),
        "{text}"
    );
    let changed = check("many", &format!("$ ciphound {}\n{text}\n", hosts.join(" ")));
    assert!(changed.is_none(), "{changed:?}");

    // With --all, each one also has its whole screen.
    let everything = Screen {
        everything: true,
        ..PLAIN
    };
    let all = many::to_terminal(&asked, &RULES, everything);
    assert!(all.contains(&render(&report("old.example"), everything)));

    let json = many::to_json(&asked, &RULES);
    let summary = json!({"places": 7, "to_change": 5, "no_answer": 1, "cant_tell": 0});
    assert_eq!(json["summary"], summary);
    // The document of one place is the same, alone or with others.
    assert_eq!(
        json["places"][1],
        data::to_dict(&report("old.example"), &RULES)
    );
    assert_eq!(json["places"][2]["error"]["code"], "no_answer");
    assert_eq!(json["places"][2]["target"], "nothing.example");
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
