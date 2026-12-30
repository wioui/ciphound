//! The examples of the documentation are what the program prints today: each one is in `tests/saved`,
//! which other tests compare with the program, or in the answer of a command that needs no server.

use std::fs;
use std::path::Path;
use std::process::Command;

/// What no other test saves.
const ALSO: [&str; 3] = [
    "Cargo.lock",
    "tests/project --profile nist",
    "without rsa tests/project/deploy/sshd_config --json",
];

/// These name what no test can save: this machine, and a project that is not in the repository.
const NOT_SAVED: [&str; 5] = [
    "  This Mac  ",
    "Waits for Shop.",
    "$ ciphound other.cbom.json",
    "$ ciphound project.cbom.json",
    "no longer uses RSA (key exchange)",
];

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).expect(path)
}

fn names(folder: &str) -> Vec<String> {
    let folder_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(folder);
    let entries = fs::read_dir(folder_path).expect(folder).flatten();
    let mut names: Vec<String> = entries
        .filter(|entry| entry.path().is_file())
        .map(|entry| format!("{folder}/{}", entry.file_name().to_string_lossy()))
        .collect();
    names.sort();
    names
}

/// The blocks of a page: the word after the marks, the line, and the text.
fn blocks(page: &str) -> Vec<(String, usize, String)> {
    let mut blocks = Vec::new();
    let mut open: Option<(String, usize, String)> = None;
    for (index, line) in page.lines().enumerate() {
        match (line.trim_start().strip_prefix("```"), &mut open) {
            (Some(_), Some(_)) => blocks.extend(open.take()),
            (Some(word), None) => open = Some((word.to_owned(), index + 1, String::new())),
            (None, Some((_, _, text))) => {
                text.push_str(line);
                text.push('\n');
            }
            (None, None) => {}
        }
    }
    blocks
}

#[test]
fn each_example_is_what_the_program_prints() {
    let mut saved: Vec<String> = names("tests/saved").iter().map(|name| read(name)).collect();
    saved.extend(ALSO.iter().map(|words| {
        let done = Command::new(env!("CARGO_BIN_EXE_ciphound"))
            .args(words.split(' '))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("COLUMNS", "80")
            .output()
            .expect("ciphound");
        let said = [done.stdout, done.stderr].concat();
        format!("$ ciphound {words}\n{}", String::from_utf8_lossy(&said))
    }));
    // JSON is saved deeper in its document than an example shows it.
    let squeeze = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let squeezed: Vec<String> = saved.iter().map(|text| squeeze(text)).collect();

    let mut pages = names("docs");
    pages.extend(["README.md", "ARCHITECTURE.md", "CONTRIBUTING.md"].map(str::to_owned));
    let mut wrong = Vec::new();
    let mut count = 0;
    for page in pages.iter().filter(|page| page.ends_with(".md")) {
        for (word, line, text) in blocks(&read(page)) {
            let is_screen = word.is_empty() && (text.starts_with("$ ") || text.starts_with("  "));
            let is_data = word == "json" && text.contains("\n  \"");
            if !is_screen && !is_data || NOT_SAVED.iter().any(|it| text.contains(it)) {
                continue;
            }
            count += 1;
            let is_there = match is_data {
                true => squeezed.iter().any(|it| it.contains(&squeeze(&text))),
                false => saved.iter().any(|it| it.contains(text.trim_end())),
            };
            if !is_there {
                wrong.push(format!("{page}:{line}\n{text}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "not in tests/saved:\n\n{}",
        wrong.join("\n")
    );
    assert!(count > 15, "{count} examples");
}

/// A version in the text is the one of the program, except in the history.
#[test]
fn the_version_is_the_one_of_the_program() {
    let version = env!("CARGO_PKG_VERSION");
    for page in names("docs")
        .iter()
        .map(String::as_str)
        .chain(["README.md", "ARCHITECTURE.md"])
    {
        for (index, line) in read(page).lines().enumerate() {
            for mark in [
                "ciphound_",
                "download/v",
                "download v",
                "ciphound-0.",
                "\"ciphound\": \"",
            ] {
                let Some((_, after)) = line.split_once(mark) else {
                    continue;
                };
                let after = if mark == "ciphound-0." {
                    format!("0.{after}")
                } else {
                    after.to_owned()
                };
                assert!(after.starts_with(version), "{page}:{}: {line}", index + 1);
            }
        }
    }
}
