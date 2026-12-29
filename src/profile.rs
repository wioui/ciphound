//! What does not match the rules of the EU, NIST or CNSA 2.0. Never a word about the company.

use jiff::civil::Date;
use toml::{Table, Value};

use crate::errors::{CiphoundError, Result};
use crate::model::{Mismatch, Report, Role, Source};
use crate::report::words;
use crate::rules::Rules;

pub const NAMES: [&str; 3] = ["eu", "nist", "cnsa2"];

/// The groups of lines on the screen, before "and 3 other rules".
const LINES: usize = 6;

/// One line of a rule.
struct Line {
    name: String,
    algorithms: Vec<String>,
    /// None is every role.
    roles: Vec<String>,
    below: Option<usize>,
    after: Option<Date>,
    source: Source,
}

impl Line {
    fn names(&self, algorithm: &str, size: Option<usize>, family: &str, role: Role) -> bool {
        let is_named = |name: &String| name == family || name == algorithm;
        self.algorithms.iter().any(is_named)
            && (self.roles.is_empty() || self.roles.iter().any(|known| known == role.word()))
            && self
                .below
                .is_none_or(|below| size.is_some_and(|size| size < below))
    }
}

fn file(name: &str) -> Option<&'static str> {
    match name {
        "eu" => Some(include_str!("../rules/profiles/eu.toml")),
        "nist" => Some(include_str!("../rules/profiles/nist.toml")),
        "cnsa2" => Some(include_str!("../rules/profiles/cnsa2.toml")),
        _ => None,
    }
}

fn day(value: &Value) -> Option<Date> {
    let day = value.as_datetime()?.date?;
    Date::new(
        day.year.try_into().ok()?,
        day.month.try_into().ok()?,
        day.day.try_into().ok()?,
    )
    .ok()
}

fn line(entry: &Table) -> Option<Line> {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).map(str::to_owned);
    let list = |key: &str| {
        let list = entry.get(key).and_then(Value::as_array);
        let texts = list.into_iter().flatten().filter_map(Value::as_str);
        texts.map(str::to_owned).collect::<Vec<_>>()
    };
    let below = entry.get("below").and_then(Value::as_integer);
    Some(Line {
        name: text("name")?,
        algorithms: list("algorithms"),
        roles: list("roles"),
        below: below.and_then(|below| below.try_into().ok()),
        after: match entry.get("after") {
            Some(value) => Some(day(value)?),
            None => None,
        },
        source: Source {
            url: text("source")?,
            read: day(entry.get("read")?)?,
        },
    })
}

fn load(name: &str) -> Result<Vec<Line>> {
    let Some(text) = file(name) else {
        let message = format!("There is no profile {}", crate::clean::text(name, 40));
        return Err(CiphoundError::usage(message, "One of: eu, nist, cnsa2"));
    };
    let lines = text.parse::<Table>().ok().and_then(|file| {
        let rules = file.get("rule")?.as_array()?;
        rules.iter().map(|rule| line(rule.as_table()?)).collect()
    });
    lines.ok_or_else(|| {
        CiphoundError::new(
            "rules",
            "The rules of ciphound cannot be read",
            "This is a mistake of ciphound: https://github.com/wioui/ciphound/issues",
        )
    })
}

/// The uses of a report that a profile does not accept, in the order of its rules.
pub fn check(report: &Report, name: &str) -> Result<Vec<Mismatch>> {
    let lines = load(name)?;
    let rules = Rules::load()?;
    let mut mismatches: Vec<Mismatch> = Vec::new();
    for line in &lines {
        for answer in report.ports.iter().flat_map(|port| &port.answers) {
            let found = &answer.found;
            let (family, size) = match rules.algorithm(&found.algorithm) {
                Some((known, size)) => (known.name.as_str(), size),
                None => (found.algorithm.as_str(), None),
            };
            if !line.names(&found.algorithm, size, family, found.role) {
                continue;
            }
            let mismatch = Mismatch {
                algorithm: found.algorithm.clone(),
                role: found.role,
                place: found.place.clone(),
                rule: line.name.clone(),
                when: line.after,
                source: line.source.clone(),
            };
            if !mismatches.contains(&mismatch) {
                mismatches.push(mismatch);
            }
        }
    }
    Ok(mismatches)
}

/// For the screen: a label, then a sentence. Each one names the rule, its date and its link.
pub fn lines(report: &Report) -> Vec<(String, String)> {
    let Some(name) = report.profile.as_deref() else {
        return Vec::new();
    };
    let label = match name {
        "eu" => "EU",
        "nist" => "NIST",
        _ => "CNSA 2.0",
    };
    let mut groups: Vec<(&str, Option<Date>, Vec<&Mismatch>)> = Vec::new();
    for mismatch in &report.mismatches {
        let same = groups
            .iter_mut()
            .find(|(rule, when, _)| *rule == mismatch.rule && *when == mismatch.when);
        match same {
            Some((_, _, list)) => list.push(mismatch),
            None => groups.push((&mismatch.rule, mismatch.when, vec![mismatch])),
        }
    }
    let mut texts: Vec<String> = groups
        .iter()
        .take(LINES)
        .map(|(rule, when, list)| sentence(rule, *when, list))
        .collect();
    if groups.len() > LINES {
        let others = words::plural(groups.len() - LINES, "other rule");
        texts.push(format!("and {others}: --json"));
    }
    if groups.is_empty() {
        let mut text = format!(
            "Nothing that ciphound saw is against the {label} rules. It sees only a part of what \
             you have."
        );
        if report
            .ports
            .iter()
            .any(|port| !port.seen.not_read.is_empty())
        {
            text += " Some things were not read.";
        }
        texts.push(text);
    } else if name == "eu" {
        texts.push("This is a summary by ciphound, not an official list.".to_owned());
    }
    let labels = std::iter::once(label).chain(std::iter::repeat(""));
    labels.map(str::to_owned).zip(texts).collect()
}

fn sentence(rule: &str, when: Option<Date>, list: &[&Mismatch]) -> String {
    let mut names: Vec<&str> = Vec::new();
    let mut places: Vec<(&str, u16, usize)> = Vec::new();
    for mismatch in list {
        if !names.contains(&mismatch.algorithm.as_str()) {
            names.push(&mismatch.algorithm);
        }
        let place = &mismatch.place;
        let place = (place.host.as_str(), place.port, place.line);
        if !places.contains(&place) {
            places.push(place);
        }
    }
    let after = when.map_or(String::new(), |on| format!(" after {}", words::day(on)));
    let link = list.first().map_or("", |first| first.source.url.as_str());
    format!(
        "Does not match {rule}{after}: {}, in {}. {link}",
        words::a_few(&names, 4),
        words::plural(places.len(), "place")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Answer, Judged, Origin, Place, Seen, Service, Standing, State, Use};
    use jiff::civil::date;

    /// A report where one file has each of these, as a signature, a key exchange and so on.
    fn report(names: &[&str], profile: &str) -> Report {
        let answers = names.iter().flat_map(|name| {
            Role::ALL.map(|role| Answer {
                found: Use {
                    algorithm: (*name).to_owned(),
                    written: (*name).to_owned(),
                    role,
                    place: Place::file("a.pem", 0),
                    standing: Standing::Written,
                    certificate: None,
                },
                state: State::Plan,
                why: String::new(),
                flaw: None,
                changes: Vec::new(),
                source: None,
            })
        });
        let seen = Seen {
            origin: Origin::File,
            program: None,
            holder: None,
            service: Service::Other,
            place: Place::file("a.pem", 0),
            greeting: None,
            cuts_browsers: Vec::new(),
            rsa_for_browsers: Vec::new(),
            uses: Vec::new(),
            not_read: Vec::new(),
        };
        let mut report = Report {
            target: "a".to_owned(),
            title: "a".to_owned(),
            notes: Vec::new(),
            day: date(2026, 12, 29),
            rules: date(2026, 12, 29),
            ports: vec![Judged {
                seen,
                answers: answers.collect(),
            }],
            fixes: Vec::new(),
            events: Vec::new(),
            profile: Some(profile.to_owned()),
            mismatches: Vec::new(),
        };
        report.mismatches = check(&report, profile).expect("a profile");
        report
    }

    #[test]
    fn every_rule_names_algorithms_that_exist() {
        let rules = Rules::load().expect("rules");
        for name in NAMES {
            for line in load(name).expect("a profile") {
                for algorithm in &line.algorithms {
                    assert!(rules.algorithm(algorithm).is_some(), "{algorithm}");
                }
                for role in &line.roles {
                    assert!(Role::ALL.iter().any(|known| known.word() == role), "{role}");
                }
            }
        }
    }

    #[test]
    fn a_size_counts_and_no_text_says_compliant() {
        let found = report(&["RSA-2048"], "nist");
        assert!(found.mismatches.iter().all(|it| it.when.is_some()));
        assert!(!report(&["RSA-1024"], "nist").mismatches.is_empty());
        let rules = Rules::load().expect("rules");
        let every: Vec<&str> = rules.algorithms.iter().map(|it| it.name.as_str()).collect();
        for name in NAMES {
            for report in [report(&every, name), report(&["ML-KEM-1024"], name)] {
                for (_, text) in lines(&report) {
                    assert!(!text.to_lowercase().contains("compliant"), "{text}");
                }
            }
        }
    }
}
