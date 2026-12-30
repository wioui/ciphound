//! Many places in one run: one answer for each, from the worst, and the date that comes next.

use serde_json::{Value, json};

use super::terminal::{self, Screen};
use super::{data, words};
use crate::errors::{CiphoundError, Result};
use crate::model::{Kind, NotRead, Report, State};
use crate::rules::Rules;
use crate::{VERSION, clean, fix, profile};

/// A place, and what ciphound says of it.
pub type Asked<'a> = (&'a str, Result<Report>);

/// The column after the names: a longer name has its own line.
const NAME: usize = 30;

/// The order of the screen. A place without an answer is not at the end, where nobody looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    ToChange(State),
    NoAnswer,
    CantTell,
    Fine,
}

fn rank(found: &Result<Report>) -> Rank {
    let Ok(report) = found else {
        return Rank::NoAnswer;
    };
    let (state, _) = words::verdict(report);
    let first = report.fixes.iter().map(|fix| fix.state).min();
    match state.into_iter().chain(first).min() {
        Some(State::Fine | State::Plan) => Rank::Fine,
        Some(State::CantTell) | None => Rank::CantTell,
        Some(state) => Rank::ToChange(state),
    }
}

fn sorted<'a, 'b>(asked: &'a [Asked<'b>]) -> Vec<(Rank, &'a Asked<'b>)> {
    let mut places: Vec<_> = asked.iter().map(|it| (rank(&it.1), it)).collect();
    // The order of the command line stays inside a rank.
    places.sort_by_key(|(rank, _)| *rank);
    places
}

/// How many places have to change, did not answer, and are in doubt.
fn counts(asked: &[Asked<'_>]) -> [usize; 3] {
    let ranks: Vec<Rank> = asked.iter().map(|(_, found)| rank(found)).collect();
    let count = |is_it: fn(&Rank) -> bool| ranks.iter().filter(|rank| is_it(rank)).count();
    [
        count(|rank| matches!(rank, Rank::ToChange(_))),
        count(|rank| *rank == Rank::NoAnswer),
        count(|rank| *rank == Rank::CantTell),
    ]
}

/// With --all, each place first has its whole screen.
pub fn to_terminal(asked: &[Asked<'_>], rules: &Rules, screen: Screen) -> String {
    let mut text = String::new();
    if screen.everything {
        let reports = asked.iter().filter_map(|(_, found)| found.as_ref().ok());
        text.extend(reports.map(|report| terminal::render(report, rules, screen)));
    }
    let places = sorted(asked);
    let longest = places
        .iter()
        .map(|(_, (name, _))| terminal::len(&shown(name)));
    let column = 2 + longest.filter(|size| *size <= NAME).max().unwrap_or(0) + 2;

    let title = words::plural(asked.len(), "place");
    let table = places.iter().flat_map(|(_, (name, found))| {
        let name = shown(name);
        let says = says(found, screen, screen.right().saturating_sub(column));
        let start = "  ".to_owned() + &screen.paint(&name, &[terminal::BOLD]);
        let gap = (column - 2).checked_sub(terminal::len(&name));
        let mut lines = Vec::new();
        let mut says = says.into_iter();
        match gap {
            Some(gap) => {
                let first = says.next().unwrap_or_default();
                lines.push(format!("{start}{}{first}", " ".repeat(gap)));
            }
            None => lines.push(start),
        }
        lines.extend(says.map(|line| format!("{}{line}", " ".repeat(column))));
        lines
    });
    let mut blocks = vec![
        screen.headline(&title, &status(asked), &[terminal::BOLD]),
        table.collect(),
    ];
    let worst = places
        .first()
        .filter(|(rank, _)| matches!(rank, Rank::ToChange(_)));
    let mut footer = format!("Rules of {}", words::day(rules.read));
    if let (Some((_, (name, _))), false) = (worst, screen.everything) {
        footer = format!("More: {}. {footer}", words::check(name));
    }
    blocks.push(screen.block(&footer, 2, &[terminal::FAINT]));
    let table = terminal::join(&blocks);
    text += &match screen.ascii_only {
        true => terminal::to_ascii(&table),
        false => table,
    };
    text
}

fn shown(name: &str) -> String {
    clean::text(name, 200)
}

/// "2 to change, 1 without an answer"
fn status(asked: &[Asked<'_>]) -> String {
    let [to_change, silent, doubts] = counts(asked);
    let parts = [
        (to_change, "to change"),
        (silent, "without an answer"),
        (doubts, "can't tell"),
    ];
    let parts = parts.iter().filter(|(count, _)| *count > 0);
    let parts: Vec<String> = parts
        .map(|(count, what)| format!("{count} {what}"))
        .collect();
    match parts.is_empty() {
        true => "nothing to change".to_owned(),
        false => parts.join(", "),
    }
}

/// What the table says of one place: its worst change, what is left, then the days that matter.
fn says(found: &Result<Report>, screen: Screen, room: usize) -> Vec<String> {
    let report = match found {
        Ok(report) => report,
        Err(error) => return terminal::wrap(&clean::text(&error.message, 300), room),
    };
    let mut lines = Vec::new();
    let (state, status) = words::verdict(report);
    let worst = report
        .fixes
        .iter()
        .min_by_key(|fix| (fix.state, fix.when.is_none(), fix.when));
    let not_read = report.ports.iter().flat_map(|port| &port.seen.not_read);
    let mut doubts = not_read.filter(|it| fix::matters(it.what)).peekable();
    match worst {
        // Something worse, without a change of its own, is what the first line says.
        Some(fix) if state.is_none_or(|state| state >= fix.state) => {
            let words = words::state(fix.state, fix.when, report.day);
            lines.extend(screen.titled(fix.state, &words, &fix.title, room));
            let mut more = Vec::new();
            let others = report.fixes.len() - 1;
            if others > 0 {
                more.push(format!("+{}", words::plural(others, "more change")));
            }
            let count = doubts.count();
            if count > 0 {
                more.push(format!("{count} not read"));
            }
            if fix.kind == Kind::Wait
                && let Some(holder) = &fix.holder
            {
                more.push(format!("waits for {holder}"));
            }
            if !more.is_empty() {
                lines.extend(terminal::wrap(&more.join(", "), room));
            }
        }
        _ => {
            let styles = state.map_or(&[terminal::BOLD][..], terminal::state_styles);
            let first = doubts.peek().filter(|_| state == Some(State::CantTell));
            let text = first.map_or(status.clone(), |doubt| {
                format!("{status}: {}", about(doubt))
            });
            let mut text = terminal::wrap(&text, room).into_iter();
            let first = text.next().unwrap_or_default();
            lines.push(match first.strip_prefix(status.as_str()) {
                Some(rest) => screen.paint(&status, styles) + rest,
                None => first,
            });
            lines.extend(text);
        }
    }
    if let Some((_, first)) = profile::lines(report).first() {
        lines.extend(terminal::wrap(first, room));
    }
    // The change already says its own day.
    let is_said = |day| worst.is_some_and(|fix| fix.when == Some(crate::model::When::Day(day)));
    let refusals = report
        .events
        .iter()
        .filter(|it| it.is_refusal && !is_said(it.day));
    let mut days: Vec<_> = refusals.collect();
    if days.is_empty() && worst.is_none() {
        days.extend(report.events.first());
    }
    for event in days {
        let text = format!("{}: {}", words::short_day(event.day), event.what);
        lines.extend(terminal::wrap(&text, room));
    }
    lines
}

fn about(doubt: &NotRead) -> String {
    format!("{}: {}", words::doubt(doubt, false), doubt.reason)
}

/// Each place is the document of one place alone, or its error.
pub fn to_json(asked: &[Asked<'_>], rules: &Rules) -> Value {
    let [to_change, no_answer, cant_tell] = counts(asked);
    let places = asked.iter().map(|(name, found)| match found {
        Ok(report) => data::to_dict(report, rules),
        Err(error) => {
            let mut found = data::error_dict(error);
            found["target"] = json!(clean::text(name, 300));
            found
        }
    });
    json!({
        "ciphound": VERSION,
        "schema": data::SCHEMA,
        "summary": {
            "places": asked.len(),
            "to_change": to_change,
            "no_answer": no_answer,
            "cant_tell": cant_tell,
        },
        "places": places.collect::<Vec<Value>>(),
    })
}

/// A word that names nothing is a mistake of the command: it is said before any connection.
pub fn check(words: &[&str]) -> Result<()> {
    /// One run is for a person who reads the answer.
    const MOST: usize = 200;
    if words.len() > MOST {
        let message = format!("{} places are too many for one run", words.len());
        let next = format!("At most {MOST}: xargs -n {MOST} ciphound < servers.txt");
        return Err(CiphoundError::usage(message, next));
    }
    let names = words
        .iter()
        .filter(|word| !std::path::Path::new(word).exists());
    for word in names {
        crate::look::server::Target::parse(word)?;
    }
    Ok(())
}
