//! `cbom.lock`: the cryptography of a project, in git.
//!
//! No line of the project and no day of writing is in it: it changes only when the cryptography
//! does. It also holds the doubts that somebody looked at and accepted, each with a reason and a day.

use std::collections::{BTreeMap, BTreeSet};

use jiff::civil::Date;
use toml::{Table, Value};

use crate::clean;
use crate::model::{Origin, Report};
use crate::report::words;
use crate::rules::matches;

pub const NAME: &str = "cbom.lock";

const HEAD: &str = "# The cryptography of this project. Written by `ciphound lock`: \
    a change here deserves a look.\nversion = 1\n";

/// Anybody can write the file: a huge one is not read.
pub const LIMIT: usize = 4 << 20;

/// Above the first doubt.
const ABOUT_DOUBTS: &str = "
# What ciphound could not read. `lock --check` fails for each one, until somebody looks at it, then
# writes why it is accepted, and until which day: until = 2027-12-31.
# In `file` and in `reason`, \"*\" is for any text: one entry can be for a whole folder.
";

/// What makes a use. The order of the fields is the order of the file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    file: String,
    role: String,
    algorithm: String,
}

/// What makes a doubt. The details of the reason are not in it: "3 files, such as A.java" changes
/// with each file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Doubt {
    file: String,
    reason: String,
}

impl Doubt {
    /// A person can write one entry for many doubts.
    fn covers(&self, other: &Self) -> bool {
        self == other || matches(&self.file, &other.file) && matches(&self.reason, &other.reason)
    }

    fn is_pattern(&self) -> bool {
        self.file.contains('*') || self.reason.contains('*')
    }
}

/// A `[[use]]` or a `[[doubt]]` of the file that is there.
struct Kept<K> {
    key: K,
    accepted: Option<String>,
    until: Option<Value>,
    /// The line where it starts, when that can be told.
    line: Option<usize>,
}

impl<K> Kept<K> {
    fn at(&self) -> String {
        match self.line {
            Some(line) => format!("{NAME}, line {line}"),
            None => NAME.to_owned(),
        }
    }

    /// What a person wrote.
    fn write(&self, text: &mut String) {
        if let Some(accepted) = &self.accepted {
            *text += &format!("accepted = {}\n", quoted(accepted));
        }
        // A wrong value stays too: a person wrote it, and `check` says what is wrong.
        match &self.until {
            Some(Value::String(day)) => *text += &format!("until = {}\n", quoted(&clean(day))),
            Some(until @ (Value::Datetime(_) | Value::Integer(_))) => {
                *text += &format!("until = {until}\n");
            }
            _ => {}
        }
    }

    /// What is wrong with its day. `what` is "RSA-1024 in a.py".
    fn over(&self, what: &str, today: Date) -> Option<String> {
        let at = self.at();
        match day(self.until.as_ref()?) {
            Some(last) if last >= today => None,
            Some(last) => Some(format!(
                "{at}: {what} was accepted until {}",
                words::day(last)
            )),
            // A doubt is never fine: nobody knows when this one ends.
            None => Some(format!(
                "{at}: {what} has an until that is not a day: write it as 2027-12-31"
            )),
        }
    }
}

/// The two lists of the file.
#[derive(Default)]
struct Lock {
    uses: Vec<Kept<Key>>,
    doubts: Vec<Kept<Doubt>>,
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
        if let Some(same) = kept.uses.iter().find(|entry| entry.key == *key) {
            same.write(&mut text);
        }
    }
    let doubts = doubts(report);
    // An entry of a person for several doubts stays while one of them is there.
    let is_there = |entry: &&Kept<Doubt>| doubts.keys().any(|doubt| entry.key.covers(doubt));
    let patterns = kept.doubts.iter().filter(|entry| entry.key.is_pattern());
    let patterns: Vec<&Kept<Doubt>> = patterns.filter(is_there).collect();
    let is_alone = |doubt: &&Doubt| !patterns.iter().any(|entry| entry.key.covers(doubt));
    let alone = doubts.keys().filter(is_alone);
    let alone = alone.map(|doubt| (doubt, kept.doubts.iter().find(|entry| entry.key == *doubt)));
    let all = patterns.iter().map(|entry| (&entry.key, Some(*entry)));
    for (at, (doubt, entry)) in all.chain(alone).enumerate() {
        if at == 0 {
            text += ABOUT_DOUBTS;
        }
        text += "\n[[doubt]]\n";
        text += &format!("reason = {}\n", quoted(&doubt.reason));
        text += &format!("file = {}\n", quoted(&doubt.file));
        match entry {
            Some(entry) => entry.write(&mut text),
            None => text += "accepted = \"\"\n",
        }
    }
    text
}

/// What `--check` has against the project: a use or a doubt that is not in the file, a day that is
/// over.
pub fn check(report: &Report, old: &str, today: Date) -> Vec<String> {
    let Some(kept) = read(old) else {
        return vec![format!(
            "{NAME} cannot be read: write it again with ciphound lock"
        )];
    };
    let uses = found(report);
    let known: BTreeSet<&Key> = kept.uses.iter().map(|entry| &entry.key).collect();
    let mut problems = Vec::new();
    for (key, &line) in uses.iter().filter(|(key, _)| !known.contains(key)) {
        let place = placed(&key.file, line);
        let (algorithm, role) = (&key.algorithm, &key.role);
        problems.push(format!(
            "{place} uses {algorithm} ({role}): it is not in {NAME}"
        ));
    }
    for entry in &kept.uses {
        if uses.contains_key(&entry.key) {
            let what = format!("{} in {}", entry.key.algorithm, entry.key.file);
            problems.extend(entry.over(&what, today));
        }
    }
    for (doubt, (line, whole)) in doubts(report) {
        let what = format!("{}: {whole}", placed(&doubt.file, line));
        // The entry for this one says more than the one for its folder.
        let exact = kept.doubts.iter().find(|entry| entry.key == doubt);
        let any = || kept.doubts.iter().find(|entry| entry.key.covers(&doubt));
        problems.extend(match exact.or_else(any) {
            None => Some(format!("can't tell: {what}. It is not in {NAME}")),
            Some(entry) => {
                let is_accepted = entry
                    .accepted
                    .as_deref()
                    .is_some_and(|it| !it.trim().is_empty());
                match (is_accepted, &entry.until) {
                    (true, Some(_)) => entry.over(&format!("\"{what}\""), today),
                    (true, None) => {
                        let at = entry.at();
                        Some(format!(
                            "{at}: \"{what}\" has no day: write until = 2027-12-31"
                        ))
                    }
                    (false, _) => Some(format!(
                        "can't tell: {what}. Nobody accepted it in {}",
                        entry.at()
                    )),
                }
            }
        });
    }
    problems
}

/// "a.py:12", or the file alone.
fn placed(file: &str, line: usize) -> String {
    match line {
        0 => file.to_owned(),
        line => format!("{file}:{line}"),
    }
}

/// How many doubts of the project have an entry with a reason of a person.
pub fn accepted(report: &Report, old: &str) -> usize {
    let kept = read(old).unwrap_or_default();
    let is_accepted = |doubt: &&Doubt| {
        let mut entries = kept.doubts.iter();
        entries.any(|entry| {
            let accepted = entry.accepted.as_deref().unwrap_or_default();
            entry.key.covers(doubt) && !accepted.trim().is_empty()
        })
    };
    doubts(report).keys().filter(is_accepted).count()
}

/// The uses and the doubts of the file that the project does not have any more. Nothing to fail for.
pub fn gone(report: &Report, old: &str) -> Vec<String> {
    let uses = found(report);
    let doubts = doubts(report);
    let kept = read(old).unwrap_or_default();
    let keys = kept.uses.into_iter().map(|entry| entry.key);
    let gone: BTreeSet<Key> = keys.filter(|key| !uses.contains_key(key)).collect();
    let line = |key: Key| {
        let Key {
            file,
            role,
            algorithm,
        } = key;
        format!("{file} no longer uses {algorithm} ({role}): ciphound lock removes it")
    };
    let over = kept.doubts.iter().map(|entry| &entry.key);
    let over = over.filter(|doubt| !doubts.keys().any(|it| doubt.covers(it)));
    let over = over.map(|doubt| {
        let Doubt { file, reason } = doubt;
        format!("no longer in doubt: {file}: {reason}. ciphound lock removes it")
    });
    gone.into_iter().map(line).chain(over).collect()
}

/// The doubts that can hide something, each with its first line, or 0, and its whole reason. The
/// folder that was asked for is ".", whatever its name on the command line.
fn doubts(report: &Report) -> BTreeMap<Doubt, (usize, String)> {
    let mut doubts = BTreeMap::new();
    let not_read = report.ports.iter().flat_map(|port| &port.seen.not_read);
    for doubt in not_read.filter(|doubt| crate::fix::matters(doubt.what)) {
        let file = match doubt.place.host == report.title {
            true => ".".to_owned(),
            // "*" is for many files, and only a person writes one.
            false => clean(&doubt.place.host).replace('*', "?"),
        };
        let reason = clean(doubt.short());
        let whole = clean::text(&doubt.reason, 300);
        let key = Doubt { file, reason };
        doubts.entry(key).or_insert((doubt.place.line, whole));
    }
    doubts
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
fn read(old: &str) -> Option<Lock> {
    if old.len() > LIMIT {
        return None;
    }
    let table = old.parse::<Table>().ok()?;
    if table.get("version")?.as_integer()? != 1 {
        return None;
    }
    Some(Lock {
        uses: entries(&table, "use", old, |word| {
            Some(Key {
                file: word("file")?,
                role: word("role")?,
                algorithm: word("algorithm")?,
            })
        })?,
        doubts: entries(&table, "doubt", old, |word| {
            Some(Doubt {
                file: word("file")?,
                reason: word("reason")?,
            })
        })?,
    })
}

/// One list of the file.
fn entries<K>(
    table: &Table,
    name: &str,
    old: &str,
    key: impl Fn(&dyn Fn(&str) -> Option<String>) -> Option<K>,
) -> Option<Vec<Kept<K>>> {
    let entries = match table.get(name) {
        Some(entries) => entries.as_array()?.as_slice(),
        None => &[],
    };
    let starts: Vec<usize> = (1..)
        .zip(old.lines())
        .filter(|(_, line)| starts_entry(line, name))
        .map(|(number, _)| number)
        .collect();
    // TOML has other ways to write a list: then no line is better than a wrong one.
    let counted = starts.len() == entries.len();
    let kept = entries.iter().enumerate().filter_map(|(index, entry)| {
        let entry = entry.as_table()?;
        Some(Kept {
            key: key(&|name| entry.get(name).and_then(Value::as_str).map(clean))?,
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

fn starts_entry(line: &str, name: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    code == format!("[[{name}]]")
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
    use crate::model::{NotRead, Place, Role, Seen, Service, Standing, Subject, Use};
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
            prefers_old: Vec::new(),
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

    fn doubted(doubts: &[(&str, &str, usize)]) -> Report {
        let mut report = report(&[RSA]);
        let not_read = &mut report.ports[0].seen.not_read;
        not_read.extend(doubts.iter().map(|&(file, reason, line)| NotRead {
            place: Place::file(file, line),
            what: Subject::File,
            reason: reason.to_owned(),
            next: String::new(),
        }));
        report.title = "x".to_owned();
        report
    }

    #[test]
    fn a_doubt_is_accepted_with_a_reason_and_a_day() {
        let today = date(2026, 12, 30);
        let project = doubted(&[
            (
                "x",
                "ciphound does not read Java (3 files, such as A.java)",
                0,
            ),
            ("src/a.py", "the value is not on this line", 3),
        ]);
        let text = write(&project, "");
        assert_eq!(text.matches("[[doubt]]").count(), 2);
        assert!(text.contains("reason = \"ciphound does not read Java\"\nfile = \".\"\n"));
        // Nobody looked at them yet.
        assert_eq!(check(&project, &text, today).len(), 2);
        assert_eq!(accepted(&project, &text), 0);

        // A reason alone is not enough, and a blank one is none.
        let reason = text.replace("accepted = \"\"", "accepted = \"We looked\"");
        let problems = check(&project, &reason, today);
        assert!(
            problems.iter().all(|it| it.contains("has no day")),
            "{problems:?}"
        );
        let blank = text.replace("accepted = \"\"", "accepted = \" \"\nuntil = 2027-12-31");
        assert_eq!(check(&project, &blank, today).len(), 2);

        let whole = text.replace(
            "accepted = \"\"",
            "accepted = \"We looked\"\nuntil = 2027-12-31",
        );
        assert_eq!(check(&project, &whole, today), [] as [String; 0]);
        assert_eq!(accepted(&project, &whole), 2);
        assert_eq!(write(&project, &whole), whole);
        let late = check(&project, &whole, date(2028, 1, 1));
        assert!(
            late[0].contains("was accepted until 31 December 2027"),
            "{late:?}"
        );

        // One more file of Java is the same doubt, and another language is not.
        let more = doubted(&[
            (
                "x",
                "ciphound does not read Java (4 files, such as A.java)",
                0,
            ),
            ("x", "ciphound does not read PHP (1 file: a.php)", 0),
        ]);
        let problems = check(&more, &whole, today);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("PHP"), "{problems:?}");
        assert!(gone(&more, &whole)[0].contains("src/a.py"));
    }

    #[test]
    fn one_entry_can_be_for_a_folder() {
        let today = date(2026, 12, 30);
        let project = doubted(&[
            ("src/a.py", "the value is not on this line", 3),
            ("src/b.py", "the value is not on this line", 9),
            ("lib/c.py", "the value is not on this line", 1),
        ]);
        let one = "\n[[doubt]]\nreason = \"the value*\"\nfile = \"src/*\"\n\
                   accepted = \"Generated\"\nuntil = 2027-12-31\n";
        let old = write(&report(&[RSA]), "") + one;
        let problems = check(&project, &old, today);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("lib/c.py:1"), "{problems:?}");
        // Written again, it is still one entry for the folder, and one for the other file.
        let new = write(&project, &old);
        assert_eq!(new.matches("[[doubt]]").count(), 2, "{new}");
        assert!(new.contains(one.trim_start()), "{new}");
        // Nobody can write one with the name of a file.
        let odd = doubted(&[("*", "the value is not on this line", 1)]);
        assert!(!write(&odd, "").contains("file = \"*\""));
    }

    #[test]
    fn a_strange_file_is_said() {
        let today = date(2026, 12, 29);
        for old in ["[[use", "version = 2", "version = 1\nuse = 3", "\u{0}"] {
            let problems = check(&report(&[RSA]), old, today);
            assert!(problems[0].starts_with("cbom.lock cannot be read"), "{old}");
        }
        let old = write(&report(&[RSA]), "") + "[[doubt]]\nreason = 3\n";
        assert!(check(&report(&[RSA]), &old, today).is_empty());
        let old = write(&report(&[RSA]), "") + "until = \"one day\"\n";
        assert!(check(&report(&[RSA]), &old, today)[0].contains("not a day"));
    }
}
