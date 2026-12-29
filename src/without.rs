//! The future, tried today: what still works without an algorithm, and what stops.

use jiff::civil::Date;
use serde_json::Value;

use crate::errors::Result;
use crate::net::Network;
use crate::report::terminal::Screen;
use crate::rules::Rules;

/// What one place does without the algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub place: String,
    /// "still works", "stops" or "can't tell".
    pub state: &'static str,
    /// "with X25519MLKEM768", or why nobody can tell.
    pub more: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// The name of the algorithm in the rules: "P-256".
    pub algorithm: String,
    pub title: String,
    pub lines: Vec<Line>,
}

/// `place` is a server, a folder, a CBOM, or nothing for this machine.
pub fn look(
    algorithm: &str,
    _place: Option<&str>,
    _rules: &Rules,
    _network: &Network,
    _today: Date,
) -> Result<Outcome> {
    Ok(Outcome {
        algorithm: algorithm.to_owned(),
        ..Outcome::default()
    })
}

pub fn to_terminal(_outcome: &Outcome, _screen: Screen) -> String {
    String::new()
}

pub fn to_json(_outcome: &Outcome) -> Value {
    Value::Null
}
