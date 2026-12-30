//! The command line.
//!
//! Exit codes: 0 whatever the answer, 1 when `--fail-on` or `lock --check` found something, and 2
//! for an error.

use std::fs::{self, File};
use std::io::{ErrorKind as Failed, Read};
use std::path::Path;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, ArgMatches, ColorChoice, Command};
use jiff::civil::Date;

use crate::console::Console;
use crate::errors::{CiphoundError, Result};
use crate::model::{Report, State};
use crate::net::Network;
use crate::report::terminal::{self, Screen};
use crate::report::{cyclonedx, data, html, lock};
use crate::rules::Rules;
use crate::{VERSION, clean, fix, profile, without};

const SLOGAN: &str = "Where do we use it, and how do we fix it?";
const EXAMPLES: [(&str, &str); 7] = [
    ("ciphound", "the tools and the services of this machine"),
    ("ciphound example.com", "a site and its SSH"),
    ("ciphound example.com:22", "one port only"),
    ("ciphound ./code", "the files of a project"),
    ("ciphound cbom.json", "the CBOM of another tool"),
    (
        "ciphound without p-256 example.com",
        "what stops without it",
    ),
    ("ciphound lock", "write cbom.lock. With --check, for CI"),
];
/// From the worst: each one also fails for those before it.
const LEVELS: [&str; 4] = ["weak", "stops", "readable-later", "any"];

pub fn main() -> u8 {
    let given: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    let console = Console::new();
    match run(&given, &console) {
        Ok(code) => code,
        Err(error) => {
            // For the person on stderr, and with --json for the program on stdout too.
            console.tell(&error.message, &error.hint);
            let mut options = given.iter().take_while(|word| *word != "--");
            if options.any(|word| word == "--json") {
                console.write_file(&data::to_json(&data::error_dict(&error)));
            }
            2
        }
    }
}

fn run(given: &[String], console: &Console) -> Result<u8> {
    let Some(options) = parse(given, console)? else {
        return Ok(0);
    };
    let screen = Screen {
        width: console.width(),
        height: console.height(),
        color: console.color,
        ascii_only: console.ascii_only,
        everything: options.get_flag("all"),
        whippet: console.shows_whippet(),
    };
    let rules = Rules::load()?;
    let words = options.get_many::<String>("place");
    let words: Vec<&str> = words.into_iter().flatten().map(String::as_str).collect();
    let today = jiff::ZonedDateTime::now().date();
    let network = Network::default();
    let out = Out {
        options: &options,
        console,
    };
    match words[..] {
        ["lock", ref rest @ ..] => return locked(rest, &out, &rules, today),
        ["without", ref rest @ ..] => {
            let [name, ref place @ ..] = *rest else {
                let next = "Name an algorithm: ciphound without p-256 example.com";
                return Err(CiphoundError::usage("Without what?", next));
            };
            let name = rules.meant(name).ok_or_else(|| {
                let message = format!("ciphound does not know {}", clean::text(name, 60));
                CiphoundError::usage(message, "For example: p-256, rsa, x25519, diffie-hellman")
            })?;
            let place = one(place)?;
            console.say(&format!("Trying without {name}"));
            let outcome = without::look(&name, place, &rules, &network, today)?;
            let text = match options.get_flag("json") {
                true => data::to_json(&without::to_json(&outcome)),
                false => without::to_terminal(&outcome, screen),
            };
            out.write(&text, options.get_flag("json"))?;
            let stops = outcome.lines.iter().any(|line| line.state == "stops");
            return Ok(u8::from(
                stops && options.get_one::<String>("fail-on").is_some(),
            ));
        }
        _ => {}
    }
    let place = one(&words)?;
    if let Some(word) = place
        && !Path::new(word).exists()
        && let Some(name) = rules.meant(word)
    {
        let message = format!("{name} is an algorithm, not a place");
        let next = format!("What stops without it: ciphound without {word} example.com");
        return Err(CiphoundError::usage(message, next));
    }
    console.say(&match place {
        Some(place) => format!("Looking at {place}"),
        None => "Asking the tools of this machine".to_owned(),
    });
    let report = report(place, &rules, &network, today, &options)?;
    let (text, is_data) = if options.get_flag("json") {
        (data::to_json(&data::to_dict(&report, &rules)), true)
    } else if let Some(version) = options.get_one::<String>("cbom") {
        (cyclonedx::render(&report, &rules, version), true)
    } else if options.get_flag("html") {
        (html::render(&report, &rules), true)
    } else {
        (terminal::render(&report, &rules, screen), false)
    };
    out.write(&text, is_data)?;
    Ok(u8::from(fails(&report, &options)))
}

/// Nothing, or one place.
fn one<'a>(words: &[&'a str]) -> Result<Option<&'a str>> {
    match words {
        [] => Ok(None),
        [word] => Ok(Some(word)),
        _ => {
            let next = "One place for each run: ciphound example.com";
            Err(CiphoundError::usage("Give one place", next))
        }
    }
}

fn report(
    place: Option<&str>,
    rules: &Rules,
    network: &Network,
    today: Date,
    options: &ArgMatches,
) -> Result<Report> {
    let mut report = crate::report(place, rules, network, today)?;
    if let Some(name) = options.get_one::<String>("profile") {
        report.mismatches = profile::check(&report, name)?;
        report.profile = Some(name.clone());
    }
    Ok(report)
}

/// Where the answer goes: the screen, or the file named with -o.
struct Out<'a> {
    options: &'a ArgMatches,
    console: &'a Console,
}

impl Out<'_> {
    fn write(&self, text: &str, is_data: bool) -> Result<()> {
        match self.options.get_one::<String>("out") {
            Some(file) => std::fs::write(file, text).map_err(|error| {
                let message = format!("Cannot write {}: {error}", clean::text(file, 200));
                CiphoundError::new("not_written", message, "Give another file with -o.")
            }),
            None if is_data => {
                self.console.write_file(text);
                Ok(())
            }
            None => {
                self.console.write(text);
                Ok(())
            }
        }
    }
}

/// The text of `cbom.lock`, or nothing when there is none.
///
/// A project can come from somebody else. A link there could lead to any file of this machine, to be
/// read, then written over. So only an ordinary file is accepted, and never read whole when it is
/// huge.
fn read_lock(file: &Path) -> Result<String> {
    match fs::symlink_metadata(file) {
        Ok(about) if about.is_file() => {}
        Err(error) if error.kind() == Failed::NotFound => return Ok(String::new()),
        _ => {
            let file = clean::text(&file.display().to_string(), 200);
            return Err(CiphoundError::new(
                "unreadable",
                format!("{file} is a link, or not an ordinary file"),
                "ciphound does not follow it. Remove it, then run: ciphound lock",
            ));
        }
    }
    let mut bytes = Vec::new();
    if let Ok(file) = File::open(file) {
        let limit = u64::try_from(lock::LIMIT).unwrap_or(u64::MAX);
        let _ = file.take(limit.saturating_add(1)).read_to_end(&mut bytes);
    }
    // A file that is not text is there all the same: `check` says that it cannot be read.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// `ciphound lock`: write `cbom.lock`, or check the project against it.
fn locked(rest: &[&str], out: &Out, rules: &Rules, today: Date) -> Result<u8> {
    let folder = one(rest)?.unwrap_or(".");
    if !Path::new(folder).is_dir() {
        let message = format!("{} is not a folder", clean::text(folder, 200));
        return Err(CiphoundError::usage(message, "ciphound lock, in a project"));
    }
    let file = Path::new(folder).join(lock::NAME);
    let old = read_lock(&file)?;
    let report = crate::report(Some(folder), rules, &Network::default(), today)?;
    // What could not be read can hold a use that nobody sees: it is said each time, and fails.
    let not_read = || report.ports.iter().flat_map(|port| &port.seen.not_read);
    let doubts: Vec<String> = not_read()
        .map(|doubt| format!("can't tell: {}: {}", doubt.place, doubt.reason))
        .collect();
    let unread = not_read().filter(|doubt| fix::matters(doubt.what)).count();
    if out.options.get_flag("check") {
        if old.is_empty() {
            let message = format!("There is no {} in {}", lock::NAME, clean::text(folder, 200));
            return Err(CiphoundError::new(
                "no_lock",
                message,
                "Write it: ciphound lock",
            ));
        }
        let problems = lock::check(&report, &old, today);
        let mut lines = match (problems.is_empty(), unread) {
            (true, 0) => vec![format!("{} says all that ciphound found", lock::NAME)],
            (true, _) => vec![format!(
                "{} says all that ciphound found, and something was not read",
                lock::NAME
            )],
            (false, _) => problems.clone(),
        };
        lines.extend(lock::gone(&report, &old));
        lines.extend(doubts);
        out.console.write(&format!("\n  {}\n", lines.join("\n  ")));
        return Ok(u8::from(!problems.is_empty() || unread > 0));
    }
    let text = lock::write(&report, &old);
    std::fs::write(&file, &text).map_err(|error| {
        let message = format!("Cannot write {}: {error}", file.display());
        CiphoundError::new("not_written", message, "Check the rights of the folder.")
    })?;
    let uses = text.matches("[[use]]").count();
    let count = crate::report::words::plural(uses, "use");
    let mut lines = vec![format!("{} written: {count}", file.display())];
    lines.extend(doubts);
    out.console.write(&format!("\n  {}\n", lines.join("\n  ")));
    Ok(0)
}

/// True when `--fail-on` asks to fail for what was found.
fn fails(report: &Report, options: &ArgMatches) -> bool {
    let Some(level) = options.get_one::<String>("fail-on") else {
        return false;
    };
    let worst = match level.as_str() {
        "weak" => State::Weak,
        "stops" => State::Stops,
        "readable-later" => State::ReadableLater,
        _ => State::CantTell,
    };
    let answers = report.ports.iter().flat_map(|port| &port.answers);
    let doubts = report.ports.iter().flat_map(|port| &port.seen.not_read);
    // A certificate that ended is a change, and not the state of a use.
    let fixes = report.fixes.iter().map(|fix| fix.state);
    answers
        .map(|answer| answer.state)
        .chain(fixes)
        .any(|state| state <= worst)
        || worst == State::CantTell && doubts.into_iter().any(|doubt| fix::matters(doubt.what))
}

// --- options -------------------------------------------------------------------------------------

fn command() -> Command {
    let switch = |name: &'static str| Arg::new(name).long(name).action(ArgAction::SetTrue);
    let examples: Vec<String> = EXAMPLES
        .iter()
        .map(|(command, what)| format!("  {command:36}{what}"))
        .collect();
    Command::new("ciphound")
        .version(VERSION)
        .disable_version_flag(true)
        .about(SLOGAN)
        .override_usage("ciphound [PLACE] [options]")
        .help_template("usage: {usage}\n\n{about}\n\n{all-args}{after-help}")
        .after_help(format!("examples:\n{}", examples.join("\n")))
        .color(ColorChoice::Never)
        .args_override_self(true)
        .no_binary_name(true)
        .arg(
            Arg::new("place")
                .value_name("PLACE")
                .num_args(0..)
                .action(ArgAction::Append)
                .help("a server, a folder, a CBOM, or nothing for this machine"),
        )
        .arg(switch("all").help("show every change and every use, with the proof"))
        .arg(switch("json").help("print JSON instead"))
        .arg(switch("html").help("print one HTML file that loads nothing"))
        .arg(
            Arg::new("cbom")
                .long("cbom")
                .value_name("VERSION")
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("1.7")
                .value_parser(cyclonedx::VERSIONS)
                .hide_possible_values(true)
                .help("print a CBOM, CycloneDX 1.7. For 1.6: --cbom=1.6"),
        )
        .arg(
            Arg::new("profile")
                .long("profile")
                .value_name("RULES")
                .value_parser(profile::NAMES)
                .hide_possible_values(true)
                .help("say what does not match: eu, nist or cnsa2"),
        )
        .arg(
            Arg::new("fail-on")
                .long("fail-on")
                .value_name("LEVEL")
                .value_parser(LEVELS)
                .hide_possible_values(true)
                .help("exit with 1 for: weak, stops, readable-later or any"),
        )
        .arg(
            Arg::new("out")
                .short('o')
                .value_name("FILE")
                .help("write the answer in this file"),
        )
        // Nothing is downloaded yet. It is accepted, so that no script breaks.
        .arg(switch("offline").hide(true))
        .arg(switch("check").help("with lock: fail when cbom.lock does not say it all"))
        .arg(
            Arg::new("version")
                .long("version")
                .action(ArgAction::Version)
                .help("show the version and exit"),
        )
}

/// The options given, or None when the help or the version was asked for.
fn parse(given: &[String], console: &Console) -> Result<Option<ArgMatches>> {
    let error = match command().try_get_matches_from(given) {
        Ok(options) => return Ok(Some(options)),
        Err(error) => error,
    };
    let context = |kind| match error.get(kind) {
        Some(ContextValue::String(text)) => Some(text.clone()),
        Some(ContextValue::Strings(texts)) => texts.first().cloned(),
        _ => None,
    };
    let every = "Every option: ciphound --help".to_owned();
    match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            console.write(&error.render().to_string());
            Ok(None)
        }
        ErrorKind::UnknownArgument => {
            let option = context(ContextKind::InvalidArg).unwrap_or_default();
            let meant = context(ContextKind::SuggestedArg);
            let meant = meant.map(|meant| format!("Did you mean {meant}?"));
            let message = format!("There is no option {option}");
            Err(CiphoundError::usage(message, meant.unwrap_or(every)))
        }
        _ => {
            let text = error.render().to_string();
            let line = text.lines().next().unwrap_or_default();
            let message = line.trim_start_matches("error: ");
            Err(CiphoundError::usage(message, every))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(words: &str) -> CiphoundError {
        let given: Vec<String> = words.split_whitespace().map(str::to_owned).collect();
        run(&given, &Console::new()).expect_err(words)
    }

    #[test]
    fn the_help_is_shown() {
        for words in [&["--help"][..], &["--version"], &["example.com", "-h"]] {
            let given: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            assert_eq!(run(&given, &Console::new()), Ok(0), "{words:?}");
        }
        let help = command().render_help().to_string();
        assert!(
            help.lines().all(|line| line.chars().count() <= 80),
            "{help}"
        );
    }

    #[test]
    fn a_mistake_says_what_to_do() {
        for (words, code, message, hint) in [
            (
                "a.example --jsno",
                "usage",
                "There is no option --jsno",
                "Did you mean --json?",
            ),
            (
                "a.example --wat",
                "usage",
                "There is no option --wat",
                "ciphound --help",
            ),
            ("a.example --all=1", "usage", "--all", "ciphound --help"),
            (
                "a.example b.example",
                "usage",
                "Give one place",
                "One place",
            ),
            (
                "p-256",
                "usage",
                "P-256 is an algorithm",
                "ciphound without p-256",
            ),
            ("without", "usage", "Without what?", "ciphound without"),
            ("without wat", "usage", "does not know wat", "p-256"),
            ("a.example --profile x", "usage", "--profile", "--help"),
            ("a.example:99999", "usage", "is not a port", "1 to 65535"),
        ] {
            let error = refused(words);
            assert_eq!(error.code, code, "{words}");
            assert!(
                error.message.contains(message),
                "{words}: {}",
                error.message
            );
            assert!(error.hint.contains(hint), "{words}: {}", error.hint);
        }
    }
}
