//! `cbom.lock`: the cryptography of a project, in git.

use jiff::civil::Date;

use crate::model::Report;

pub const NAME: &str = "cbom.lock";

/// The new text of the file. `old` is the one that is there, or empty: what a person wrote in it
/// is kept.
pub fn write(_report: &Report, _old: &str) -> String {
    String::new()
}

/// What `--check` has against the project: a use that is not in the file, a day that is over.
pub fn check(_report: &Report, _old: &str, _today: Date) -> Vec<String> {
    Vec::new()
}
