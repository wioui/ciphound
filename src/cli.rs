//! The command line.
//!
//! Exit codes: 0 whatever the answer, 2 for an error.

use std::path::Path;

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, ArgMatches, ColorChoice, Command};

use crate::console::Console;
use crate::errors::{CiphoundError, Result};
use crate::look::server::{self, Target};
use crate::net::Network;
use crate::report::data;
use crate::report::terminal::{self, Screen};
use crate::rules::Rules;
use crate::{VERSION, clean, judge};

const SLOGAN: &str = "Where do we use it, and how do we fix it?";
const EXAMPLES: [(&str, &str); 4] = [
    (
        "ciphound example.com",
        "what a site and its SSH use, and what to change",
    ),
    ("ciphound example.com:22", "one port only"),
    ("ciphound example.com --all", "every use, with its proof"),
    ("ciphound example.com --json", "the same, for a program"),
];
/// Commands that will come. Until then, their name is not the one of a server.
const LATER: [&str; 3] = ["lock", "forget", "without"];

pub fn main() -> u8 {
    let given: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    let console = Console::new();
    match run(&given, &console) {
        Ok(()) => 0,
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

fn run(given: &[String], console: &Console) -> Result<()> {
    let screen = Screen {
        width: console.width(),
        color: console.color,
        ascii_only: console.ascii_only,
        everything: false,
        whippet: console.shows_whippet(),
    };
    if given.is_empty() {
        let more = [("ciphound --help", "every option")];
        let examples = [&EXAMPLES[..], &more].concat();
        console.write(&terminal::welcome(SLOGAN, &examples, screen));
        return Ok(());
    }
    let Some(options) = parse(given, console)? else {
        return Ok(());
    };
    let rules = Rules::load()?;
    let words = options.get_many::<String>("server");
    let words: Vec<&String> = words.into_iter().flatten().collect();
    let target = target(&words, &rules)?;
    console.say(&format!("Asking {target}"));
    let seen = server::look(&target, &Network::default())?;
    let today = jiff::ZonedDateTime::now().date();
    let report = judge::report(&target.to_string(), seen, &rules, today);
    if options.get_flag("json") {
        console.write_file(&data::to_json(&data::to_dict(&report, &rules)));
        return Ok(());
    }
    let screen = Screen {
        everything: options.get_flag("all"),
        ..screen
    };
    console.write(&terminal::render(&report, &rules, screen));
    Ok(())
}

/// The server to look at. The other words that ciphound will know have an answer too.
fn target(words: &[&String], rules: &Rules) -> Result<Target> {
    let not_yet = |what: String| {
        let next = "Today it looks at a server: ciphound example.com";
        CiphoundError::new("not_built", format!("ciphound cannot {what} yet"), next)
    };
    let word = match words {
        [first, ..] if LATER.contains(&first.as_str()) => {
            return Err(not_yet(format!("do \"{first}\"")));
        }
        [word] => word.as_str(),
        _ => {
            let next = "One server for each run: ciphound example.com";
            return Err(CiphoundError::usage("Give one server", next));
        }
    };
    if let Some(name) = rules.meant(word) {
        return Err(not_yet(format!("look for {name} everywhere")));
    }
    if Path::new(word).exists() {
        let name = clean::text(word, 200);
        let mut error = not_yet("read files".to_owned());
        error.message += &format!(", and {name} is one");
        return Err(error);
    }
    Target::parse(word)
}

// --- options -------------------------------------------------------------------------------------

fn command() -> Command {
    let switch = |name: &'static str| Arg::new(name).long(name).action(ArgAction::SetTrue);
    let examples: Vec<String> = EXAMPLES
        .iter()
        .map(|(command, what)| format!("  {command:30}{what}"))
        .collect();
    Command::new("ciphound")
        .version(VERSION)
        .disable_version_flag(true)
        .about(SLOGAN)
        .override_usage("ciphound SERVER [options]")
        .help_template("usage: {usage}\n\n{about}\n\n{all-args}{after-help}")
        .after_help(format!("examples:\n{}", examples.join("\n")))
        .color(ColorChoice::Never)
        .args_override_self(true)
        .no_binary_name(true)
        .arg(
            Arg::new("server")
                .value_name("SERVER")
                .num_args(0..)
                .action(ArgAction::Append)
                .help("a name or an address, with a port if you want one only"),
        )
        .arg(switch("all").help("show every change and every use, with the proof"))
        .arg(switch("json").help("print JSON instead"))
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
        for words in [&[][..], &["--help"], &["--version"], &["example.com", "-h"]] {
            let given: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            assert_eq!(run(&given, &Console::new()), Ok(()), "{words:?}");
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
            ("--all", "usage", "Give one server", "ciphound example.com"),
            (
                "a.example b.example",
                "usage",
                "Give one server",
                "One server",
            ),
            (
                "p-256",
                "not_built",
                "look for P-256 everywhere",
                "ciphound example.com",
            ),
            (
                "prime256v1",
                "not_built",
                "look for P-256 everywhere",
                "ciphound example.com",
            ),
            (
                "without p-256",
                "not_built",
                "do \"without\"",
                "ciphound example.com",
            ),
            (
                "lock --all",
                "not_built",
                "do \"lock\"",
                "ciphound example.com",
            ),
            (
                "./src",
                "not_built",
                "read files yet, and ./src is one",
                "ciphound example.com",
            ),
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
