//! ciphound in front of a project with invented names: `tests/project`.
//!
//! One file of each kind that ciphound reads, each with something to find. After a change that
//! you want, write the saved texts again and read the difference in git:
//!
//!     SAVE=1 cargo test --test project

use std::fmt::Write as _;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::{env, fs};

use ciphound::look::bom;
use ciphound::model::{Origin, Report, State};
use ciphound::net::Network;
use ciphound::report::terminal::{self, Screen};
use ciphound::report::{cyclonedx, data, html, lock};
use ciphound::rules::Rules;
use ciphound::{profile, without};
use jiff::civil::{Date, date};

/// The day of these tests.
const TODAY: Date = date(2026, 12, 29);
const PROJECT: &str = "tests/project";
const PLAIN: Screen = Screen {
    width: 80,
    height: 24,
    color: false,
    ascii_only: false,
    everything: false,
    whippet: false,
};

fn rules() -> Rules {
    let mut rules = Rules::load().expect("rules");
    rules.read = TODAY;
    rules
}

fn report_of(place: &str, rules: &Rules) -> Report {
    ciphound::report(Some(place), rules, &Network::default(), TODAY).expect(place)
}

/// The first line that is not what was saved, or None. With `SAVE`, the text is saved instead.
fn check(name: &str, found: &str) -> Option<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/saved");
    let saved = folder.join(name);
    if env::var_os("SAVE").is_some() {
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

#[test]
fn a_project_prints_what_was_saved() {
    let rules = rules();
    let mut report = report_of(PROJECT, &rules);
    let first = terminal::render(&report, &rules, PLAIN);
    assert!(first.lines().count() <= 22, "{first}");
    assert!(
        first.lines().all(|line| line.chars().count() <= 80),
        "{first}"
    );
    let everything = Screen {
        everything: true,
        ..PLAIN
    };
    let mut text = format!("$ ciphound {PROJECT}\n{first}\n");
    let all = terminal::render(&report, &rules, everything);
    write!(text, "$ ciphound {PROJECT} --all\n{all}\n").expect("a text");

    // A rule is named with its day and its link, and nobody is called compliant.
    report.mismatches = profile::check(&report, "nist").expect("a profile");
    report.profile = Some("nist".to_owned());
    assert!(!report.mismatches.is_empty());
    let with_rules = terminal::render(&report, &rules, PLAIN);
    assert!(with_rules.contains("NIST"), "{with_rules}");
    assert!(
        !with_rules.to_lowercase().contains("compliant"),
        "{with_rules}"
    );
    write!(text, "$ ciphound {PROJECT} --profile nist\n{with_rules}\n").expect("a text");

    // One file alone, and what a program reads of it.
    let file = format!("{PROJECT}/deploy/nginx.conf");
    let one = report_of(&file, &rules);
    let json = data::to_json(&data::to_dict(&one, &rules));
    write!(text, "$ ciphound {file} --json\n{json}\n").expect("a text");
    assert_eq!(check("project.txt", &text), None);
}

#[test]
fn a_file_that_says_nothing_is_not_fine() {
    let rules = rules();
    let unknown = ciphound::report(Some("Cargo.lock"), &rules, &Network::default(), TODAY);
    assert_eq!(unknown.expect_err("no report").code, "unknown_file");
}

/// The serial number is new each time: the rest is the same for the same uses.
fn without_serial(text: &str) -> String {
    let is_serial = |line: &&str| !line.trim_start().starts_with("\"serialNumber\"");
    let lines: Vec<&str> = text.lines().filter(is_serial).collect();
    lines.join("\n") + "\n"
}

#[test]
fn a_cbom_is_written_and_read_again() {
    let rules = rules();
    let report = report_of(PROJECT, &rules);
    let written = cyclonedx::render(&report, &rules, "1.7");
    assert_eq!(check("project.cbom.json", &without_serial(&written)), None);
    for version in cyclonedx::VERSIONS {
        let text = cyclonedx::render(&report, &rules, version);
        assert!(bom::is_bom(&text), "{version}");
        let again = bom::read("cbom.json", &text).expect("a CBOM");
        let seen = again.seen.first().expect("one file");
        assert_eq!(seen.origin, Origin::Bom);
        // In and out are the same: each entry is a use, and none is a doubt.
        assert_eq!(seen.not_read, [], "{version}");
        let entries = text.matches("\"cryptographic-asset\"").count();
        let note = &again.notes.first().expect("a note").1;
        assert!(note.starts_with(&format!("{entries} entries")), "{note}");
    }
}

#[test]
fn the_lock_fails_for_a_new_use_and_not_for_a_moved_line() {
    let rules = rules();
    let report = report_of(PROJECT, &rules);
    let text = lock::write(&report, "");
    assert_eq!(check("project.lock", &text), None);
    assert_eq!(lock::write(&report, &text), text);
    // What could not be read fails until a person says why it is accepted, and until when.
    let doubts = lock::check(&report, &text, TODAY);
    assert_eq!(doubts.len(), 1, "{doubts:?}");
    assert!(doubts[0].contains("app/tokens.py:6"), "{doubts:?}");
    let text = text.replace(
        "file = \"app/tokens.py\"\naccepted = \"\"\n",
        "file = \"app/tokens.py\"\naccepted = \"It is SHA-256\"\nuntil = 2027-12-31\n",
    );
    assert_eq!(lock::check(&report, &text, TODAY), [] as [String; 0]);
    // Written again, it is the same text, and what a person added stays.
    let accepted = text.replacen(
        "file = \"app/client.py\"\n",
        "file = \"app/client.py\"\naccepted = \"A cache key\"\nuntil = 2027-06-30\n",
        1,
    );
    assert_eq!(lock::write(&report, &accepted), accepted);
    assert_eq!(lock::write(&report, &text), text);

    // Without one of its uses, the file is behind the project.
    let (start, rest) = text.split_once("[[use]]").expect("a use");
    let (_, others) = rest.split_once("[[use]]").expect("two uses");
    let behind = format!("{start}[[use]]{others}");
    let problems = lock::check(&report, &behind, TODAY);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("app/client.py:"), "{problems:?}");
    assert!(problems[0].contains("is not in cbom.lock"), "{problems:?}");

    // The day of an accepted use is over.
    let late = date(2027, 7, 1);
    let over = lock::check(&report, &accepted, late);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(over[0].contains("until 30 June 2027"), "{over:?}");
}

/// A project of somebody else, whose `cbom.lock` leads to a file of this machine.
#[test]
fn the_lock_never_follows_a_link() {
    let place = env::temp_dir().join(format!("ciphound-link-{}", std::process::id()));
    let project = place.join("project");
    fs::create_dir_all(&project).expect("a folder");
    fs::write(project.join("a.py"), "hashlib.md5(b)\n").expect("a file");
    let mine = place.join("mine");
    fs::write(&mine, "mine\n").expect("a file");
    let lock = project.join("cbom.lock");
    symlink("../mine", &lock).expect("a link");
    let run = |words: &[&str]| {
        let done = Command::new(env!("CARGO_BIN_EXE_ciphound"))
            .args(words)
            .arg(&project)
            .output()
            .expect("ciphound");
        let said = String::from_utf8_lossy(&done.stderr).into_owned();
        (done.status.code(), said)
    };

    for words in [&["lock"][..], &["lock", "--check"]] {
        let (code, said) = run(words);
        assert_eq!(code, Some(2), "{words:?}: {said}");
        assert!(said.contains("is a link"), "{words:?}: {said}");
    }
    assert_eq!(fs::read_to_string(&mine).expect("mine"), "mine\n");

    // A link to nothing would make a new file somewhere else.
    fs::remove_file(&lock).expect("the link");
    symlink("../new", &lock).expect("a link");
    assert_eq!(run(&["lock"]).0, Some(2));
    assert!(!place.join("new").exists());

    // Without it, the file is written, then found.
    fs::remove_file(&lock).expect("the link");
    assert_eq!(run(&["lock", "--check"]).0, Some(2));
    assert_eq!(run(&["lock"]).0, Some(0));
    assert_eq!(run(&["lock", "--check"]).0, Some(0));
    fs::remove_dir_all(&place).expect("the end");
}

#[test]
fn without_an_algorithm() {
    let rules = rules();
    let network = Network::default();
    let mut text = String::new();
    for name in ["RSA", "X25519"] {
        let outcome = without::look(name, Some(PROJECT), &rules, &network, TODAY).expect(name);
        let screen = without::to_terminal(&outcome, PLAIN);
        assert!(
            screen.lines().all(|line| line.chars().count() <= 80),
            "{screen}"
        );
        write!(text, "$ ciphound without {name} {PROJECT}\n{screen}\n").expect("a text");
    }
    assert_eq!(check("project-without.txt", &text), None);
}

#[test]
fn the_html_loads_nothing() {
    let rules = rules();
    let report = report_of(PROJECT, &rules);
    let page = html::render(&report, &rules);
    let lower = page.to_lowercase();
    for loaded in [
        "<script", "<img", "<link", "<iframe", "src=", "@import", "url(",
    ] {
        assert!(!lower.contains(loaded), "{loaded}");
    }
    // A link goes to a source of the rules, to the page itself, or holds a day for a calendar.
    for link in page.split("href=\"").skip(1) {
        let address = link.split('"').next().unwrap_or_default();
        let starts = ["https://", "data:text/calendar", "#"];
        assert!(
            starts.iter().any(|start| address.starts_with(start)),
            "{address}"
        );
    }
    assert!(page.contains("tests/project"), "the name of the project");
    assert!(page.contains("deploy/nginx.conf:11"), "where to change");
    let weak = report.fixes.iter().filter(|fix| fix.state == State::Weak);
    assert!(weak.count() > 3);
}
