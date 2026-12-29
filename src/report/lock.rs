//! `cbom.lock`: the cryptography of a project, in git.
//!
//! No line of the project and no day of writing is in it: it changes only when the cryptography
//! does.

use std::collections::{BTreeMap, BTreeSet};

use jiff::civil::Date;
use toml::{Table, Value};

use crate::clean;
use crate::model::{Origin, Report};
use crate::report::words;

pub const NAME: &str = "cbom.lock";

const HEAD: &str = "# The cryptography of this project. Written by `ciphound lock`: \
    a change here deserves a look.\nversion = 1\n";

/// Anybody can write the file: a huge one is not read.
pub const LIMIT: usize = 4 << 20;

/// What makes a use. The order of the fields is the order of the file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    file: String,
    role: String,
    algorithm: String,
}

/// A `[[use]]` of the file that is there.
struct Kept {
    key: Key,
    accepted: Option<String>,
    until: Option<Value>,
    /// The line where it starts, when that can be told.
    line: Option<usize>,
}

/// The new text of the file. `old` is the one that is there, or empty: what a person wrote in it
/// is kept.
pub fn write(report: &Report, old: &str) -> String {
    let kept = read(old).unwrap_or_default();
    let mut text = HEAD.to_owned();
    for key in found(report).keys() {
        text += "\n[[use]]\n";
        text += &format!("algorithm = {}\n", quoted(&key.algorithm));
        text += &format!("role = {}\n", quoted(&key.role));
        text += &format!("file = {}\n", quoted(&key.file));
        let same = || kept.iter().filter(|entry| entry.key == *key);
        if let Some(accepted) = same().find_map(|entry| entry.accepted.as_deref()) {
            text += &format!("accepted = {}\n", quoted(accepted));
        }
        if let Some(until) = same().find_map(|entry| entry.until.as_ref()) {
            // A wrong value stays too: a person wrote it, and `check` says what is wrong.
            match until {
                Value::String(day) => text += &format!("until = {}\n", quoted(&clean(day))),
                Value::Datetime(_) | Value::Integer(_) => text += &format!("until = {until}\n"),
                _ => {}
            }
        }
    }
    text
}

/// What `--check` has against the project: a use that is not in the file, a day that is over.
pub fn check(report: &Report, old: &str, today: Date) -> Vec<String> {
    let Some(kept) = read(old) else {
        return vec![format!(
            "{NAME} cannot be read: write it again with ciphound lock"
        )];
    };
    let uses = found(report);
    let known: BTreeSet<&Key> = kept.iter().map(|entry| &entry.key).collect();
    let mut problems = Vec::new();
    for (key, &line) in uses.iter().filter(|(key, _)| !known.contains(key)) {
        let place = match line {
            0 => key.file.clone(),
            line => format!("{}:{line}", key.file),
        };
        let (algorithm, role) = (&key.algorithm, &key.role);
        problems.push(format!(
            "{place} uses {algorithm} ({role}): it is not in {NAME}"
        ));
    }
    for entry in kept.iter().filter(|entry| uses.contains_key(&entry.key)) {
        let Some(until) = &entry.until else {
            continue;
        };
        let at = match entry.line {
            Some(line) => format!("{NAME}, line {line}"),
            None => NAME.to_owned(),
        };
        let what = format!("{} in {}", entry.key.algorithm, entry.key.file);
        match day(until) {
            Some(last) if last >= today => {}
            Some(last) => problems.push(format!(
                "{at}: {what} was accepted until {}",
                words::day(last)
            )),
            // A doubt is never fine: nobody knows when this one ends.
            None => problems.push(format!(
                "{at}: {what} has an until that is not a day: write it as 2027-12-31"
            )),
        }
    }
    problems
}

/// The uses of the file that the project does not have any more. Nothing to fail for.
pub fn gone(report: &Report, old: &str) -> Vec<String> {
    let uses = found(report);
    let kept = read(old).unwrap_or_default().into_iter();
    let gone: BTreeSet<Key> = kept
        .map(|entry| entry.key)
        .filter(|key| !uses.contains_key(key))
        .collect();
    let line = |key: Key| {
        let Key {
            file,
            role,
            algorithm,
        } = key;
        format!("{file} no longer uses {algorithm} ({role}): ciphound lock removes it")
    };
    gone.into_iter().map(line).collect()
}

/// The uses of the files and the CBOMs, each with its first line, or 0.
fn found(report: &Report) -> BTreeMap<Key, usize> {
    let mut uses = BTreeMap::new();
    let ports = report.ports.iter();
    let files = ports.filter(|port| matches!(port.seen.origin, Origin::File | Origin::Bom));
    for answer in files.flat_map(|port| &port.answers) {
        let key = Key {
            file: clean(&answer.found.place.host),
            role: answer.found.role.word().to_owned(),
            algorithm: clean(&answer.found.algorithm),
        };
        let first = uses.entry(key).or_insert(0);
        let line = answer.found.place.line;
        if line != 0 && (*first == 0 || line < *first) {
            *first = line;
        }
    }
    uses
}

/// None when this is not a `cbom.lock` that we know.
fn read(old: &str) -> Option<Vec<Kept>> {
    if old.len() > LIMIT {
        return None;
    }
    let table = old.parse::<Table>().ok()?;
    if table.get("version")?.as_integer()? != 1 {
        return None;
    }
    let uses = match table.get("use") {
        Some(uses) => uses.as_array()?.as_slice(),
        None => &[],
    };
    let starts: Vec<usize> = (1..)
        .zip(old.lines())
        .filter(|(_, line)| starts_use(line))
        .map(|(number, _)| number)
        .collect();
    // TOML has other ways to write a list: then no line is better than a wrong one.
    let counted = starts.len() == uses.len();
    let kept = uses.iter().enumerate().filter_map(|(index, entry)| {
        let entry = entry.as_table()?;
        let word = |name: &str| entry.get(name).and_then(Value::as_str).map(clean);
        Some(Kept {
            key: Key {
                file: word("file")?,
                role: word("role")?,
                algorithm: word("algorithm")?,
            },
            // A sentence of a person: a longer limit, so that it is not cut.
            accepted: entry
                .get("accepted")
                .and_then(Value::as_str)
                .map(|sentence| clean::text(sentence, 1000)),
            until: entry.get("until").cloned(),
            line: starts.get(index).copied().filter(|_| counted),
        })
    });
    Some(kept.collect())
}

fn starts_use(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    code.chars()
        .filter(|c| !c.is_whitespace())
        .eq("[[use]]".chars())
}

fn day(until: &Value) -> Option<Date> {
    match until {
        Value::Datetime(at) => {
            let date = at.date?;
            let year = i16::try_from(date.year).ok()?;
            let month = i8::try_from(date.month).ok()?;
            Date::new(year, month, i8::try_from(date.day).ok()?).ok()
        }
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn clean(value: &str) -> String {
    clean::text(value, 200)
}

/// A TOML string. `value` is clean: it has no control character.
fn quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;
    use crate::model::{Place, Role, Seen, Service, Standing, Use};
    use crate::rules::Rules;

    const RSA: (&str, Role, &str, usize) = ("RSA-2048", Role::Signature, "src/token.py", 7);
    const TLS: (&str, Role, &str, usize) = ("TLS 1.0", Role::Protocol, "deploy/nginx.conf", 41);

    fn report(uses: &[(&str, Role, &str, usize)]) -> Report {
        let seen = uses.iter().map(|&(algorithm, role, file, line)| Seen {
            origin: Origin::File,
            program: None,
            holder: None,
            service: Service::Other,
            place: Place::file(file, 0),
            greeting: None,
            cuts_browsers: Vec::new(),
            rsa_for_browsers: Vec::new(),
            uses: vec![Use {
                algorithm: algorithm.to_owned(),
                written: algorithm.to_owned(),
                role,
                place: Place::file(file, line),
                standing: Standing::Written,
                certificate: None,
            }],
            not_read: Vec::new(),
        });
        let rules = Rules::load().expect("rules");
        crate::judge::report("x", seen.collect(), &rules, date(2026, 12, 29))
    }

    #[test]
    fn the_same_project_gives_the_same_text() {
        let text = write(&report(&[RSA, TLS, RSA]), "");
        assert_eq!(text, write(&report(&[TLS, RSA]), &text));
        assert_eq!(text.matches("[[use]]").count(), 2);
        assert!(text.find("nginx") < text.find("token.py"));
        assert!(text.ends_with("\"src/token.py\"\n"));
    }

    #[test]
    fn what_a_person_wrote_is_kept_until_its_day() {
        let project = report(&[RSA]);
        let added = "accepted = \"Only \\\"RS256\\\" \\\\ there\"\nuntil = 2027-12-31\n";
        let old = write(&project, "") + added;
        assert_eq!(write(&project, &old), old);
        assert!(check(&project, &old, date(2027, 12, 31)).is_empty());
        assert_eq!(
            check(&project, &old, date(2028, 1, 1)),
            ["cbom.lock, line 4: RSA-2048 in src/token.py was accepted until 31 December 2027"]
        );
    }

    #[test]
    fn a_new_use_fails_and_a_moved_line_does_not() {
        let old = write(&report(&[RSA]), "");
        let today = date(2026, 12, 29);
        let moved = (RSA.0, RSA.1, RSA.2, 90);
        assert!(check(&report(&[moved]), &old, today).is_empty());
        assert_eq!(
            check(&report(&[RSA, TLS]), &old, today),
            ["deploy/nginx.conf:41 uses TLS 1.0 (protocol): it is not in cbom.lock"]
        );
        assert_eq!(
            gone(&report(&[]), &old),
            ["src/token.py no longer uses RSA-2048 (signature): ciphound lock removes it"]
        );
    }

    #[test]
    fn a_strange_file_is_said() {
        let today = date(2026, 12, 29);
        for old in ["[[use", "version = 2", "version = 1\nuse = 3", "\u{0}"] {
            let problems = check(&report(&[RSA]), old, today);
            assert!(problems[0].starts_with("cbom.lock cannot be read"), "{old}");
        }
        let old = write(&report(&[RSA]), "") + "until = \"one day\"\n";
        assert!(check(&report(&[RSA]), &old, today)[0].contains("not a day"));
    }
}
