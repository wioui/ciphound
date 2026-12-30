//! Words that several views share.

use jiff::civil::Date;

use crate::model::{Answer, Kind, NotRead, Report, State, Subject, When};
use crate::{fix, shell};

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn month(day: Date) -> &'static str {
    let at = usize::try_from(day.month()).unwrap_or(1);
    MONTHS.get(at.wrapping_sub(1)).unwrap_or(&"?")
}

/// The command that looks again, and shows if a change worked. This machine has no name.
pub fn check(target: &str) -> String {
    match target {
        "" => "ciphound".to_owned(),
        target => format!("ciphound {}", shell::quote(target)),
    }
}

/// "15 March 2027"
pub fn day(day: Date) -> String {
    format!("{} {} {}", day.day(), month(day), day.year())
}

/// "15 Mar 2027"
pub fn short_day(day: Date) -> String {
    format!("{} {} {}", day.day(), &month(day)[..3], day.year())
}

/// What a doubt is about. The key exchange of a real connection is known: when post-quantum is in
/// doubt, only the answer to a client that offers nothing else is not.
///
/// A screen that already names the server leaves out the place.
pub fn doubt(doubt: &NotRead, has_place: bool) -> String {
    let place = has_place.then(|| doubt.place.to_string());
    match (doubt.what, place) {
        // A file, an entry or a tool is where its doubt is: "this file of a.py:6" says it twice.
        (Subject::File | Subject::Named | Subject::Entry | Subject::Tool, _) => {
            doubt.place.to_string()
        }
        (Subject::PostQuantum, place) => format!(
            "if {} accepts post-quantum when nothing else is offered",
            place.as_deref().unwrap_or("it")
        ),
        (what, Some(place)) => format!("{} of {place}", what.word()),
        (what, None) => what.word().to_owned(),
    }
}

/// "A, B and C"
pub fn listed<S: AsRef<str>>(names: &[S]) -> String {
    let names: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    match names.split_last() {
        None => String::new(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// "A, B, C and 6 others"
pub fn a_few<S: AsRef<str>>(names: &[S], most: usize) -> String {
    if names.len() <= most + 1 {
        return listed(names);
    }
    let mut shown: Vec<&str> = names.iter().take(most).map(AsRef::as_ref).collect();
    let rest = format!("{} others", names.len() - most);
    shown.push(&rest);
    listed(&shown)
}

/// The same text, as the start of a sentence.
pub fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => String::new(),
    }
}

/// "an RSA-1024 key", "a P-256 key": the first letter as it is said.
pub fn a_or_an(name: &str) -> &'static str {
    match name.starts_with(['R', 'E', 'M', 'S', 'X']) {
        true => "an",
        false => "a",
    }
}

/// "1 change", "3 changes"
pub fn plural(count: usize, noun: &str) -> String {
    let s = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{s}")
}

/// "stops on 15 March 2027". A day that has passed is not in the future.
pub fn state(state: State, when: Option<When>, today: Date) -> String {
    match (state, when) {
        (State::Stops, Some(When::Day(on))) if on < today => format!("stopped on {}", day(on)),
        (State::Stops, Some(When::Day(on))) => format!("stops on {}", day(on)),
        (State::Stops, Some(When::NextRelease)) => "stops with the next OpenSSH".to_owned(),
        _ => state.word().to_owned(),
    }
}

/// "3 files, not counted. weak today: TLS 1.0 and RC4", with its label.
pub fn about_tests(report: &Report) -> Option<(String, String)> {
    let answers = report.tests.iter().flat_map(|port| &port.answers);
    let mut names: Vec<&str> = Vec::new();
    for answer in answers.filter(|answer| answer.state == State::Weak) {
        if !names.contains(&answer.found.algorithm.as_str()) {
            names.push(&answer.found.algorithm);
        }
    }
    let mut text = format!("{}, not counted", plural(report.test_files, "file"));
    if !names.is_empty() {
        text += &format!(". {}: {}", State::Weak.word(), a_few(&names, 4));
    }
    (report.test_files > 0).then(|| ("Tests".to_owned(), text))
}

/// The worst use, wherever it was seen: what has to change one day is not one. A change does not always
/// go with it.
fn worst(report: &Report) -> Option<(State, String)> {
    let answers = report.ports.iter().flat_map(|port| &port.answers);
    let found = answers.filter(|answer| !matches!(answer.state, State::Plan | State::Fine));
    let when = |answer: &Answer| answer.changes.iter().map(|change| change.when).min();
    let worst = found.min_by_key(|answer| (answer.state, when(answer)))?;
    Some((worst.state, state(worst.state, when(worst), report.day)))
}

/// What the first line says, in every view. "Nothing to change" needs two things: everything that
/// counts was read, and no use is worse than `change one day`. No state: it is a count, or nothing at all.
pub fn verdict(report: &Report) -> (Option<State>, String) {
    let not_read = report.ports.iter().flat_map(|port| &port.seen.not_read);
    let doubts = not_read.filter(|doubt| fix::matters(doubt.what)).count();
    let mine = report.fixes.iter().filter(|fix| fix.kind != Kind::Wait);
    let wait = report.fixes.iter().find(|fix| fix.kind == Kind::Wait);
    let wait = wait.map(|fix| (fix.state, state(fix.state, fix.when, report.day)));
    let worst = match (wait, worst(report)) {
        (Some(wait), Some(worst)) if worst.0 < wait.0 => Some(worst),
        (wait, worst) => wait.or(worst),
    };
    match (mine.count(), worst) {
        (0, Some((state, words))) => (Some(state), words),
        (0, None) if doubts > 0 => (Some(State::CantTell), State::CantTell.word().to_owned()),
        (0, None) if report.ports.is_empty() => {
            let words = match report.read {
                0 => "nothing read",
                _ => "no cryptography found",
            };
            (None, words.to_owned())
        }
        (0, None) => (Some(State::Fine), "nothing to change".to_owned()),
        (count, _) if doubts > 0 => (
            None,
            format!("{}, {doubts} not read", plural(count, "change")),
        ),
        (count, _) => (None, plural(count, "change")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn days_and_lists() {
        assert_eq!(day(date(2027, 3, 15)), "15 March 2027");
        assert_eq!(short_day(date(2027, 9, 5)), "5 Sep 2027");
        assert_eq!(listed::<&str>(&[]), "");
        assert_eq!(listed(&["A"]), "A");
        assert_eq!(listed(&["A", "B", "C"]), "A, B and C");
        assert_eq!(a_few(&["A", "B", "C"], 2), "A, B and C");
        assert_eq!(a_few(&["A", "B", "C", "D"], 2), "A, B and 2 others");
        assert_eq!(
            (sentence("été"), sentence("")),
            ("Été".into(), String::new())
        );
        assert_eq!(
            (plural(1, "change"), plural(2, "change")),
            ("1 change".into(), "2 changes".into())
        );
    }

    #[test]
    fn a_state_can_have_a_day() {
        let today = date(2026, 12, 29);
        let on = |day| state(State::Stops, Some(When::Day(day)), today);
        assert_eq!(on(date(2027, 3, 15)), "stops on 15 March 2027");
        assert_eq!(on(today), "stops on 29 December 2026");
        assert_eq!(on(date(2026, 12, 28)), "stopped on 28 December 2026");
        assert_eq!(
            state(State::Stops, Some(When::NextRelease), today),
            "stops with the next OpenSSH"
        );
        assert_eq!(state(State::Weak, None, today), "weak today");
    }
}
