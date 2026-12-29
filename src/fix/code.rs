//! What to change in a file of code.

use crate::model::{Fix, Judged};
use crate::rules::Rules;

/// The names that `look::code` gives to `Seen.program`.
pub const LANGUAGES: [&str; 4] = ["python", "javascript", "typescript", "go"];

/// The changes for one file of code.
pub fn fixes(_port: &Judged, _rules: &Rules) -> Vec<Fix> {
    Vec::new()
}
